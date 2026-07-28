/*
 * uhttpd - Tiny single-threaded httpd
 *
 *   Copyright (C) 2010-2013 Jo-Philipp Wich <xm@subsignal.org>
 *   Copyright (C) 2013 Felix Fietkau <nbd@openwrt.org>
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#ifndef _DEFAULT_SOURCE
# define _DEFAULT_SOURCE
#endif

#define _GNU_SOURCE
#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "uhttpd.h"

#define PROXY_PREFIX_HEADER_MAX (16 * 1024)

static bool proxy_prefix_path_match(struct proxy_prefix *target,
				    const char *path, size_t len)
{
	if (len < target->prefix_len ||
	    strncmp(path, target->prefix, target->prefix_len))
		return false;

	if (len == target->prefix_len)
		return true;

	return path[target->prefix_len] == '/' || path[target->prefix_len] == '?';
}

static struct proxy_prefix *proxy_prefix_find_target(const char *path, size_t len)
{
	struct proxy_prefix *target, *best = NULL;

	list_for_each_entry(target, &conf.proxy_prefixes, list) {
		if (!proxy_prefix_path_match(target, path, len))
			continue;

		if (!best || target->prefix_len > best->prefix_len)
			best = target;
	}

	return best;
}

static int set_nonblock(int fd)
{
	int flags = fcntl(fd, F_GETFL);

	if (flags < 0)
		return -1;

	return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void proxy_close_client(struct client *cl)
{
	cl->request.connection_close = true;
	cl->state = CLIENT_STATE_CLOSE;
	cl->us->eof = true;
	ustream_state_change(cl->us);
}

static void proxy_error_response(struct client *cl, int code, const char *summary)
{
	ustream_printf(cl->us,
		"HTTP/1.1 %d %s\r\n"
		"Connection: close\r\n"
		"Content-Length: 0\r\n"
		"\r\n",
		code, summary);
	proxy_close_client(cl);
}

static void proxy_free(struct client *cl)
{
	struct dispatch_proxy *p = &cl->dispatch.proxy;

	if (p->connecting) {
		uloop_fd_delete(&p->conn);
		close(p->conn.fd);
		p->connecting = false;
	}

	if (p->upstream_open) {
		ustream_free(&p->sfd.stream);
		close(p->sfd.fd.fd);
		p->upstream_open = false;
	}

	free(p->initial);
	p->initial = NULL;
}

static void proxy_close_fds(struct client *cl)
{
	struct dispatch_proxy *p = &cl->dispatch.proxy;

	if (p->connecting)
		close(p->conn.fd);

	if (p->upstream_open)
		close(p->sfd.fd.fd);
}

static void proxy_maybe_close_after_upstream_eof(struct client *cl)
{
	struct dispatch_proxy *p = &cl->dispatch.proxy;

	if (!p->upstream_eof)
		return;

	if (ustream_pending_data(cl->us, true))
		return;

	proxy_close_client(cl);
}

static int proxy_connect_backend(struct client *cl);
static void proxy_drain_client(struct client *cl);
static void proxy_forward_upstream(struct dispatch_proxy *p);
static bool proxy_parse_port(const char *str, unsigned int *port);

struct proxy_forwarded_state {
	const char *host;
	size_t host_len;
	unsigned int port;
	bool has_proto;
	bool has_host;
	bool has_port;
	bool has_for;
};

static void proxy_shutdown_upstream_write(struct dispatch_proxy *p)
{
	if (!p->upstream_open || p->upstream_write_shutdown || p->initial)
		return;

	if (ustream_pending_data(&p->sfd.stream, true))
		return;

	if (shutdown(p->sfd.fd.fd, SHUT_WR) && errno != ENOTCONN) {
		p->upstream_eof = true;
		proxy_maybe_close_after_upstream_eof(p->cl);
		return;
	}

	p->upstream_write_shutdown = true;
	ustream_set_read_blocked(p->cl->us, true);
}

static void proxy_flush_initial(struct dispatch_proxy *p)
{
	struct ustream *us = &p->sfd.stream;
	int len, ret;

	while (p->initial && p->initial_off < p->initial_len) {
		len = p->initial_len - p->initial_off;
		ret = ustream_write(us, p->initial + p->initial_off, len, false);
		if (ret <= 0)
			break;

		p->initial_off += ret;
	}

	if (p->initial && p->initial_off >= p->initial_len) {
		free(p->initial);
		p->initial = NULL;
		p->initial_len = 0;
		p->initial_off = 0;
		if (p->client_eof) {
			proxy_drain_client(p->cl);
			proxy_shutdown_upstream_write(p);
			return;
		}

		ustream_set_read_blocked(p->cl->us, false);
		uh_client_read_cb(p->cl);
	}
}

static int proxy_find_header_end(const char *buf, int len)
{
	int i;

	for (i = 3; i < len; i++)
		if (buf[i - 3] == '\r' && buf[i - 2] == '\n' &&
		    buf[i - 1] == '\r' && buf[i] == '\n')
			return i + 1;

	return -1;
}

static bool proxy_header_name_eq(const char *name, size_t len,
				 const char *expected)
{
	return strlen(expected) == len && !strncasecmp(name, expected, len);
}

static bool proxy_header_value_has_token(const char *value, size_t len,
					 const char *token)
{
	size_t token_len = strlen(token);
	const char *end = value + len;
	const char *p = value;

	while (p < end) {
		while (p < end && (*p == ' ' || *p == '\t' || *p == ','))
			p++;

		value = p;
		while (p < end && *p != ',')
			p++;

		while (p > value && (p[-1] == ' ' || p[-1] == '\t'))
			p--;

		if ((size_t)(p - value) == token_len &&
		    !strncasecmp(value, token, token_len))
			return true;

		while (p < end && *p != ',')
			p++;
	}

	return false;
}

static bool proxy_parse_port_n(const char *str, size_t len, unsigned int *port)
{
	char buf[6];

	if (!len || len >= sizeof(buf))
		return false;

	memcpy(buf, str, len);
	buf[len] = 0;
	return proxy_parse_port(buf, port);
}

static bool proxy_addr_to_string(struct uh_addr *addr, char *buf, size_t len,
				 bool bracket)
{
	char tmp[INET6_ADDRSTRLEN];
	const void *src;
	int ret;

	if (addr->family == AF_INET) {
		src = &addr->in;
		if (!inet_ntop(AF_INET, src, buf, len))
			return false;
		return true;
	}

	if (addr->family != AF_INET6)
		return false;

	src = &addr->in6;
	if (!inet_ntop(AF_INET6, src, tmp, sizeof(tmp)))
		return false;

	if (bracket) {
		ret = snprintf(buf, len, "[%s]", tmp);
		return ret >= 0 && ret < (int)len;
	}

	ret = snprintf(buf, len, "%s", tmp);
	return ret >= 0 && ret < (int)len;
}

static void proxy_scan_forwarded_state(struct client *cl, const char *buf,
				       int header_end, bool trusted_peer,
				       struct proxy_forwarded_state *state)
{
	const char *headers_end = buf + header_end - 2;
	const char *line, *line_end;
	const char *colon, *value, *value_end;
	size_t line_len, name_len;
	const char *last_colon;

	memset(state, 0, sizeof(*state));
	state->port = cl->srv_addr.port;

	line = memmem(buf, header_end, "\r\n", 2);
	if (!line)
		return;

	line += 2;
	while (line < headers_end) {
		line_end = memmem(line, headers_end - line, "\r\n", 2);
		if (!line_end)
			return;

		line_len = line_end - line;
		colon = memchr(line, ':', line_len);
		if (!colon) {
			line = line_end + 2;
			continue;
		}

		name_len = colon - line;
		if (proxy_header_name_eq(line, name_len, "X-Forwarded-Proto"))
			state->has_proto = true;
		else if (proxy_header_name_eq(line, name_len, "X-Forwarded-Host"))
			state->has_host = true;
		else if (proxy_header_name_eq(line, name_len, "X-Forwarded-Port"))
			state->has_port = true;
		else if (trusted_peer &&
			 proxy_header_name_eq(line, name_len, "X-Forwarded-For"))
			state->has_for = true;

		if (!proxy_header_name_eq(line, name_len, "Host")) {
			line = line_end + 2;
			continue;
		}

		value = colon + 1;
		while (value < line_end && (*value == ' ' || *value == '\t'))
			value++;

		value_end = line_end;
		while (value_end > value &&
		       (value_end[-1] == ' ' || value_end[-1] == '\t'))
			value_end--;

		state->host = value;
		state->host_len = value_end - value;

		if (value < value_end && *value == '[') {
			const char *end = memchr(value, ']', value_end - value);

			if (end && end + 1 < value_end && end[1] == ':')
				proxy_parse_port_n(end + 2, value_end - end - 2,
						   &state->port);
			line = line_end + 2;
			continue;
		}

		last_colon = memrchr(value, ':', value_end - value);
		if (last_colon && memchr(value, ':', last_colon - value) == NULL)
			proxy_parse_port_n(last_colon + 1,
					   value_end - last_colon - 1,
					   &state->port);

		line = line_end + 2;
	}
}

static char *proxy_build_forwarded_headers(struct client *cl, const char *buf,
					   int header_end, bool trusted_peer,
					   size_t *len)
{
	const char *proto = cl->tls ? "https" : "http";
	struct proxy_forwarded_state state;
	char fallback_host[INET6_ADDRSTRLEN + 2];
	char fallback_with_port[INET6_ADDRSTRLEN + 8];
	char port_buf[6];
	char peer[INET6_ADDRSTRLEN];
	char *headers, *out;
	size_t needed = 0;
	int fallback_len, ret;

	proxy_scan_forwarded_state(cl, buf, header_end, trusted_peer, &state);
	if (!state.host_len) {
		if (!proxy_addr_to_string(&cl->srv_addr, fallback_host,
					  sizeof(fallback_host), true))
			return NULL;

		fallback_len = snprintf(fallback_with_port,
					sizeof(fallback_with_port), "%s:%u",
					fallback_host, cl->srv_addr.port);
		if (fallback_len < 0 ||
		    fallback_len >= (int)sizeof(fallback_with_port))
			return NULL;

		state.host = fallback_with_port;
		state.host_len = fallback_len;
		state.port = cl->srv_addr.port;
	}

	if (!proxy_addr_to_string(&cl->peer_addr, peer, sizeof(peer), false))
		return NULL;

	snprintf(port_buf, sizeof(port_buf), "%u", state.port);
	if (!state.has_proto)
		needed += sizeof("X-Forwarded-Proto: \r\n") - 1 +
			  strlen(proto);
	if (!state.has_host)
		needed += sizeof("X-Forwarded-Host: \r\n") - 1 +
			  state.host_len;
	if (!state.has_port)
		needed += sizeof("X-Forwarded-Port: \r\n") - 1 +
			  strlen(port_buf);
	if (!state.has_for)
		needed += sizeof("X-Forwarded-For: \r\n") - 1 +
			  strlen(peer);

	headers = malloc(needed + 1);
	if (!headers)
		return NULL;

	out = headers;
	if (!state.has_proto) {
		ret = sprintf(out, "X-Forwarded-Proto: %s\r\n", proto);
		out += ret;
	}
	if (!state.has_host) {
		ret = sprintf(out, "X-Forwarded-Host: %.*s\r\n",
			      (int)state.host_len, state.host);
		out += ret;
	}
	if (!state.has_port) {
		ret = sprintf(out, "X-Forwarded-Port: %s\r\n", port_buf);
		out += ret;
	}
	if (!state.has_for) {
		ret = sprintf(out, "X-Forwarded-For: %s\r\n", peer);
		out += ret;
	}

	*out = 0;
	*len = needed;
	return headers;
}

static bool proxy_request_is_websocket(const char *buf, int header_end)
{
	const char *headers_end = buf + header_end - 2;
	const char *line;
	const char *line_end;
	bool has_connection_upgrade = false;
	bool has_upgrade_websocket = false;
	size_t line_len, name_len;
	const char *colon, *value;

	line = memmem(buf, header_end, "\r\n", 2);
	if (!line)
		return false;

	line += 2;

	while (line < headers_end) {
		line_end = memmem(line, headers_end - line, "\r\n", 2);
		if (!line_end)
			return false;

		line_len = line_end - line;
		colon = memchr(line, ':', line_len);
		if (colon) {
			name_len = colon - line;
			value = colon + 1;
			while (value < line_end &&
			       (*value == ' ' || *value == '\t'))
				value++;

			if (proxy_header_name_eq(line, name_len, "Connection")) {
				if (proxy_header_value_has_token(value,
								 line_end - value,
								 "upgrade"))
					has_connection_upgrade = true;
			} else if (proxy_header_name_eq(line, name_len, "Upgrade")) {
				if (proxy_header_value_has_token(value,
								 line_end - value,
								 "websocket"))
					has_upgrade_websocket = true;
			}
		}

		line = line_end + 2;
	}

	return has_connection_upgrade && has_upgrade_websocket;
}

static bool is_trusted_peer(struct uh_addr *addr)
{
	uint32_t a;

	if (addr->family != AF_INET)
		return false;

	a = htonl(addr->in.s_addr);
	return ((a >= 0x7F000000) && (a <= 0x7FFFFFFF)) ||
	       ((a >= 0x0A000000) && (a <= 0x0AFFFFFF)) ||
	       ((a >= 0xAC100000) && (a <= 0xAC1FFFFF)) ||
	       ((a >= 0xC0A80000) && (a <= 0xC0A8FFFF));

	return 0;
}

static bool proxy_rewrite_request_headers(struct client *cl, int header_end)
{
	static const char close_header[] = "Connection: close\r\n";
	struct dispatch_proxy *p = &cl->dispatch.proxy;
	const char *headers_end = p->initial + header_end - 2;
	const char *line, *line_end;
	const char *colon;
	char *rewritten, *out, *forwarded_headers;
	size_t line_len, name_len, body_len, forwarded_len;
	bool is_websocket;
	bool trusted_peer;
	bool skip;

	is_websocket = proxy_request_is_websocket(p->initial, header_end);
	trusted_peer = is_trusted_peer(&cl->peer_addr);
	forwarded_headers = proxy_build_forwarded_headers(cl, p->initial,
							  header_end,
							  trusted_peer,
							  &forwarded_len);
	if (!forwarded_headers)
		return false;

	line_end = memmem(p->initial, header_end, "\r\n", 2);
	if (!line_end) {
		free(forwarded_headers);
		return false;
	}

	rewritten = malloc(p->initial_len + sizeof(close_header) + forwarded_len);
	if (!rewritten) {
		free(forwarded_headers);
		return false;
	}

	out = rewritten;
	memcpy(out, p->initial, line_end + 2 - p->initial);
	out += line_end + 2 - p->initial;

	line = line_end + 2;
	while (line < headers_end) {
		line_end = memmem(line, headers_end - line, "\r\n", 2);
		if (!line_end) {
			free(rewritten);
			free(forwarded_headers);
			return false;
		}

		line_len = line_end - line;
		colon = memchr(line, ':', line_len);
		name_len = colon ? (size_t)(colon - line) : 0;
		skip = false;

		if (colon) {
			if (!is_websocket &&
			    (proxy_header_name_eq(line, name_len, "Connection") ||
			     proxy_header_name_eq(line, name_len, "Proxy-Connection")))
				skip = true;

			if (!trusted_peer &&
			    proxy_header_name_eq(line, name_len, "X-Forwarded-For"))
				skip = true;
		}

		if (!skip) {
			memcpy(out, line, line_end + 2 - line);
			out += line_end + 2 - line;
		}

		line = line_end + 2;
	}

	memcpy(out, forwarded_headers, forwarded_len);
	out += forwarded_len;
	free(forwarded_headers);

	if (!is_websocket) {
		memcpy(out, close_header, sizeof(close_header) - 1);
		out += sizeof(close_header) - 1;
	}

	memcpy(out, "\r\n", 2);
	out += 2;

	body_len = p->initial_len - header_end;
	if (body_len) {
		memcpy(out, p->initial + header_end, body_len);
		out += body_len;
	}

	free(p->initial);
	p->initial = rewritten;
	p->initial_len = out - rewritten;
	p->initial_off = 0;

	return true;
}

static bool proxy_append_initial(struct client *cl, const char *buf, int len)
{
	struct dispatch_proxy *p = &cl->dispatch.proxy;
	char *new_buf;
	int header_end;

	if (len <= 0)
		return true;

	new_buf = realloc(p->initial, p->initial_len + len);
	if (!new_buf) {
		proxy_error_response(cl, 502, "Bad Gateway");
		return false;
	}

	p->initial = new_buf;
	memcpy(p->initial + p->initial_len, buf, len);
	p->initial_len += len;
	ustream_consume(cl->us, len);

	header_end = proxy_find_header_end(p->initial, p->initial_len);
	if (header_end < 0) {
		if (p->initial_len >= PROXY_PREFIX_HEADER_MAX) {
			proxy_error_response(cl, 431, "Request Header Fields Too Large");
			return false;
		}

		return true;
	}

	if (header_end > PROXY_PREFIX_HEADER_MAX) {
		proxy_error_response(cl, 431, "Request Header Fields Too Large");
		return false;
	}

	p->header_complete = true;
	ustream_set_read_blocked(cl->us, true);

	if (!proxy_rewrite_request_headers(cl, header_end)) {
		proxy_error_response(cl, 502, "Bad Gateway");
		return false;
	}

	if (proxy_connect_backend(cl)) {
		proxy_error_response(cl, 502, "Bad Gateway");
		return false;
	}

	return true;
}

static void proxy_drain_client(struct client *cl)
{
	struct dispatch_proxy *p = &cl->dispatch.proxy;
	struct ustream *upstream = &p->sfd.stream;
	char *buf;
	int len, ret;

	if (!p->upstream_open || p->initial) {
		ustream_set_read_blocked(cl->us, true);
		return;
	}

	if (ustream_pending_data(upstream, true)) {
		ustream_set_read_blocked(cl->us, true);
		return;
	}

	while (1) {
		buf = ustream_get_read_buf(cl->us, &len);
		if (!buf || !len)
			break;

		ret = ustream_write(upstream, buf, len, false);
		if (ret <= 0) {
			ustream_set_read_blocked(cl->us, true);
			break;
		}

		ustream_consume(cl->us, ret);

		if (ret < len) {
			ustream_set_read_blocked(cl->us, true);
			break;
		}
	}
}

static void proxy_forward_client(struct client *cl)
{
	struct dispatch_proxy *p = &cl->dispatch.proxy;

	if (p->client_eof) {
		ustream_set_read_blocked(cl->us, true);
		return;
	}

	proxy_drain_client(cl);
}

static void proxy_forward_upstream(struct dispatch_proxy *p)
{
	struct client *cl = p->cl;
	struct ustream *us = &p->sfd.stream;
	char *buf;
	int len, ret;

	if (ustream_pending_data(cl->us, true)) {
		ustream_set_read_blocked(us, true);
		return;
	}

	while (1) {
		buf = ustream_get_read_buf(us, &len);
		if (!buf || !len)
			break;

		ret = ustream_write(cl->us, buf, len, false);
		if (ret <= 0) {
			ustream_set_read_blocked(us, true);
			break;
		}

		ustream_consume(us, ret);

		if (ret < len) {
			ustream_set_read_blocked(us, true);
			break;
		}
	}

	proxy_maybe_close_after_upstream_eof(cl);
}

static void proxy_upstream_read_cb(struct ustream *us, int bytes)
{
	struct dispatch_proxy *p = container_of(us, struct dispatch_proxy, sfd.stream);

	uloop_timeout_set(&p->cl->timeout, conf.network_timeout * 1000);
	proxy_forward_upstream(p);
}

static void proxy_upstream_write_cb(struct ustream *us, int bytes)
{
	struct dispatch_proxy *p = container_of(us, struct dispatch_proxy, sfd.stream);

	if (p->initial)
		proxy_flush_initial(p);

	if (!p->initial) {
		if (p->client_eof) {
			proxy_drain_client(p->cl);
			proxy_shutdown_upstream_write(p);
			return;
		}

		ustream_set_read_blocked(p->cl->us, false);
		uh_client_read_cb(p->cl);
	}
}

static void proxy_upstream_state_cb(struct ustream *us)
{
	struct dispatch_proxy *p = container_of(us, struct dispatch_proxy, sfd.stream);

	if (us->eof || us->write_error) {
		p->upstream_eof = true;
		proxy_maybe_close_after_upstream_eof(p->cl);
	}
}

static void proxy_open_upstream(struct client *cl, int fd)
{
	struct dispatch_proxy *p = &cl->dispatch.proxy;
	struct ustream *us = &p->sfd.stream;

	p->upstream_open = true;
	us->notify_read = proxy_upstream_read_cb;
	us->notify_write = proxy_upstream_write_cb;
	us->notify_state = proxy_upstream_state_cb;
	us->string_data = false;
	ustream_fd_init(&p->sfd, fd);

	proxy_flush_initial(p);
}

static void proxy_connect_cb(struct uloop_fd *fd, unsigned int events)
{
	struct dispatch_proxy *p = container_of(fd, struct dispatch_proxy, conn);
	struct client *cl = p->cl;
	int error = 0;
	socklen_t len = sizeof(error);

	uloop_fd_delete(fd);
	p->connecting = false;

	if (getsockopt(fd->fd, SOL_SOCKET, SO_ERROR, &error, &len) || error) {
		close(fd->fd);
		proxy_error_response(cl, 502, "Bad Gateway");
		return;
	}

	proxy_open_upstream(cl, fd->fd);
}

static int proxy_connect_backend(struct client *cl)
{
	struct dispatch_proxy *p = &cl->dispatch.proxy;
	int fd = -1;
	int ret;

	if (!p->target->backend_valid)
		return -1;

	fd = socket(p->target->family, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;

	if (set_nonblock(fd))
		goto error;

	ret = connect(fd, (struct sockaddr *)&p->target->addr, p->target->addrlen);
	if (!ret) {
		proxy_open_upstream(cl, fd);
		return 0;
	}

	if (errno == EINPROGRESS) {
		p->conn.fd = fd;
		p->conn.cb = proxy_connect_cb;
		p->connecting = true;
		if (uloop_fd_add(&p->conn, ULOOP_WRITE)) {
			p->connecting = false;
			goto error;
		}
		return 0;
	}

error:
	close(fd);
	return -1;
}

static bool proxy_parse_port(const char *str, unsigned int *port)
{
	unsigned long val;
	char *end;

	if (!str || !*str)
		return false;

	errno = 0;
	val = strtoul(str, &end, 10);
	if (errno || *end || val == 0 || val > 65535)
		return false;

	*port = val;
	return true;
}

static bool proxy_parse_backend_addr(const char *backend,
				     struct sockaddr_storage *addr,
				     socklen_t *addrlen,
				     int *family)
{
	char host[INET6_ADDRSTRLEN];
	const char *port_str;
	const char *colon;
	unsigned int port;
	size_t host_len;

	memset(addr, 0, sizeof(*addr));

	if (*backend == '[') {
		const char *end = strchr(backend, ']');
		struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)addr;

		if (!end || end[1] != ':')
			return false;

		host_len = end - backend - 1;
		if (!host_len || host_len >= sizeof(host))
			return false;

		memcpy(host, backend + 1, host_len);
		host[host_len] = 0;
		port_str = end + 2;
		if (!proxy_parse_port(port_str, &port))
			return false;

		if (inet_pton(AF_INET6, host, &sin6->sin6_addr) != 1)
			return false;

		sin6->sin6_family = AF_INET6;
		sin6->sin6_port = htons(port);
		*addrlen = sizeof(*sin6);
		*family = AF_INET6;
		return true;
	}

	colon = strrchr(backend, ':');
	if (!colon || colon == backend || !colon[1])
		return false;

	if (strchr(backend, ':') != colon)
		return false;

	host_len = colon - backend;
	if (host_len >= sizeof(host))
		return false;

	memcpy(host, backend, host_len);
	host[host_len] = 0;
	port_str = colon + 1;
	if (!proxy_parse_port(port_str, &port))
		return false;

	{
		struct sockaddr_in *sin = (struct sockaddr_in *)addr;

		if (inet_pton(AF_INET, host, &sin->sin_addr) != 1)
			return false;

		sin->sin_family = AF_INET;
		sin->sin_port = htons(port);
		*addrlen = sizeof(*sin);
		*family = AF_INET;
		return true;
	}
}

static struct proxy_prefix *proxy_check_request_target(char *buf, int len)
{
	struct proxy_prefix *target;
	char *newline;
	char *method_end;
	char *request_target;
	char *request_target_end;

	newline = strstr(buf, "\r\n");
	if (!newline)
		return NULL;

	method_end = memchr(buf, ' ', newline - buf);
	if (!method_end)
		return NULL;

	request_target = method_end + 1;
	request_target_end = memchr(request_target, ' ', newline - request_target);
	if (!request_target_end || request_target_end == request_target)
		return NULL;

	if (*request_target != '/')
		return NULL;

	target = proxy_prefix_find_target(request_target,
					  request_target_end - request_target);
	if (!target)
		return NULL;

	return target;
}

static bool proxy_prefix_exists(const char *prefix)
{
	struct proxy_prefix *target;

	list_for_each_entry(target, &conf.proxy_prefixes, list)
		if (!strcmp(target->prefix, prefix))
			return true;

	return false;
}

int uh_proxy_prefix_add(const char *spec)
{
	static const char http_prefix[] = "http://";
	struct proxy_prefix *target;
	struct sockaddr_storage addr;
	char *copy, *eq, *backend;
	char *prefix;
	socklen_t addrlen = 0;
	int family = 0;
	bool backend_valid = false;

	copy = strdup(spec);
	if (!copy)
		return -1;

	eq = strchr(copy, '=');
	if (!eq || eq == copy) {
		free(copy);
		return -1;
	}

	*eq++ = 0;
	backend = eq;

	if (*copy != '/' || !copy[1] || copy[strlen(copy) - 1] == '/') {
		free(copy);
		return -1;
	}

	if (proxy_prefix_exists(copy)) {
		free(copy);
		return -1;
	}

	if (!strncmp(backend, http_prefix, sizeof(http_prefix) - 1)) {
		backend += sizeof(http_prefix) - 1;
		if (!strchr(backend, '/'))
			backend_valid = proxy_parse_backend_addr(backend, &addr,
								 &addrlen, &family);
	}

	target = calloc(1, sizeof(*target));
	prefix = strdup(copy);
	if (!target || !prefix) {
		free(target);
		free(prefix);
		free(copy);
		return -1;
	}

	target->prefix = prefix;
	target->prefix_len = strlen(prefix);
	target->backend_valid = backend_valid;
	if (backend_valid) {
		memcpy(&target->addr, &addr, sizeof(target->addr));
		target->addrlen = addrlen;
		target->family = family;
	} else {
		fprintf(stderr, "uhttpd: proxy prefix %s has invalid backend, returning 502\n",
			target->prefix);
	}
	list_add_tail(&target->list, &conf.proxy_prefixes);
	free(copy);

	return 0;
}

enum proxy_prefix_init_result uh_proxy_prefix_try_init(struct client *cl, char *buf, int len)
{
	struct proxy_prefix *target;
	struct dispatch_proxy *p = &cl->dispatch.proxy;

	if (list_empty(&conf.proxy_prefixes))
		return PROXY_PREFIX_INIT_NO_MATCH;

	target = proxy_check_request_target(buf, len);
	if (!target)
		return PROXY_PREFIX_INIT_NO_MATCH;

	memset(&cl->dispatch, 0, sizeof(cl->dispatch));
	p = &cl->dispatch.proxy;
	p->cl = cl;
	p->target = target;
	cl->dispatch.free = proxy_free;
	cl->dispatch.close_fds = proxy_close_fds;
	cl->dispatch.write_cb = uh_proxy_prefix_client_write_cb;
	cl->state = CLIENT_STATE_PROXY;

	proxy_append_initial(cl, buf, len);

	return PROXY_PREFIX_INIT_HANDLED;
}

bool uh_proxy_prefix_client_cb(struct client *cl, char *buf, int len)
{
	struct dispatch_proxy *p = &cl->dispatch.proxy;

	if (p->client_eof) {
		proxy_drain_client(cl);
		proxy_shutdown_upstream_write(p);
		return false;
	}

	if (!p->header_complete) {
		proxy_append_initial(cl, buf, len);
		return true;
	}

	proxy_forward_client(cl);
	return false;
}

void uh_proxy_prefix_client_write_cb(struct client *cl)
{
	struct dispatch_proxy *p = &cl->dispatch.proxy;

	if (p->upstream_open) {
		ustream_set_read_blocked(&p->sfd.stream, false);
		proxy_forward_upstream(p);
	}

	proxy_maybe_close_after_upstream_eof(cl);
}

bool uh_proxy_prefix_client_eof(struct client *cl)
{
	struct dispatch_proxy *p = &cl->dispatch.proxy;

	p->client_eof = true;
	ustream_set_read_blocked(cl->us, true);

	if (!p->header_complete)
		return true;

	proxy_drain_client(cl);
	proxy_shutdown_upstream_write(p);
	return false;
}
