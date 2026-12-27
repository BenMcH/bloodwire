#define _GNU_SOURCE
#include "dashboard.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <libgen.h>
#include <linux/capability.h>
#include <microhttpd.h>
#include <net/if.h>
#include <qrencode.h>
#include <signal.h>
#include <sodium.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef BW_NETLINK
#include "netlink.h"
#include "route.h"
static bool direct = true;
#endif

#define LIMIT (256 * 1024)
#define EQ(a, b) (strcmp(a, b) == 0)
#define WG "/usr/bin/wg"
#define IP "/usr/bin/ip"
#define DEV "bw0"
static char output[LIMIT], state[LIMIT];
static int dir = -1, channel = -1;
static bool put(const char *s) {
  if (!s || strlen(s) >= LIMIT)
    return false;
  strcpy(output, s);
  return true;
}
static bool readfd(int fd, char *buf) {
  ssize_t n = read(fd, buf, LIMIT - 1);
  char extra;
  if (n <= 0 || read(fd, &extra, 1) != 0 || memchr(buf, 0, n))
    return false;
  buf[n] = 0;
  return true;
}
static bool load(const char *path, char *buf) {
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0)
    return false;
  struct stat st;
  bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && readfd(fd, buf);
  close(fd);
  return ok;
}
static bool writefile(const char *path, const char *data) {
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if (fd < 0)
    return false;
  bool ok =
      write(fd, data, strlen(data)) == (ssize_t)strlen(data) && !fsync(fd);
  if (close(fd) || !ok) {
    unlink(path);
    return false;
  }
  return true;
}
// State publication is atomic. An open descriptor pins a complete generation
// even while the manager is committing a subsequent change.
static bool snapshot(const char *path) {
  int fd = open(path, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0)
    return false;
  struct stat st;
  bool ok = !fstat(fd, &st) && st.st_uid == geteuid() && !(st.st_mode & 077);
  int file = ok ? openat(fd, "state.json",
                         O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
                : -1;
  close(fd);
  if (file < 0)
    return false;
  ok = !fstat(file, &st) && S_ISREG(st.st_mode) && readfd(file, state);
  close(file);
  return ok && put(state);
}
static bool backup(char *path, const char *contents) {
  char *copy = strdup(path);
  if (!copy)
    return false;
  int fd = open(dirname(copy), O_DIRECTORY | O_CLOEXEC);
  free(copy);
  if (fd < 0)
    return false;
  char tmp[48];
  snprintf(tmp, sizeof tmp, ".bloodwire-%08x", randombytes_random());
  bool ok = false;
  if (!fchdir(fd) && writefile(tmp, contents)) {
    ok = !link(tmp, basename(path));
    unlink(tmp);
    if (fsync(fd))
      ok = false;
  }
  close(fd);
  return ok;
}
static bool save(const char *data) {
  char tmp[64];
  snprintf(tmp, sizeof tmp, ".tmp-%08x", randombytes_random());
  if (!writefile(tmp, data))
    return false;
  // Keep the last three generations in the same owner-only directory.
  // Hard links pin complete inodes even if publication is interrupted.
  if (access("state.json", F_OK) == 0) {
    if ((rename("previous.2", "previous.3") && errno != ENOENT) ||
        (rename("previous.1", "previous.2") && errno != ENOENT) ||
        link("state.json", "previous.1") || fsync(dir)) {
      unlink(tmp);
      return false;
    }
  }
  if (rename(tmp, "state.json")) {
    unlink(tmp);
    return false;
  }
  return !fsync(dir);
}
// User-chosen passwords are stored as libsodium Argon2id hashes. If no
// password is supplied, keep the historical generated 64-hex password so
// existing deployments and tooling can still read it from the admin file.
static bool password_record(char *out, size_t cap) {
  const char *chosen = getenv("BLOODWIRE_ADMIN_PASSWORD");
  if (chosen && *chosen) {
    size_t n = strlen(chosen);
    bool ok = n >= 8 && n <= 128 && cap >= crypto_pwhash_STRBYTES &&
              !crypto_pwhash_str(out, chosen, n,
                                 crypto_pwhash_OPSLIMIT_INTERACTIVE,
                                 crypto_pwhash_MEMLIMIT_INTERACTIVE);
    unsetenv("BLOODWIRE_ADMIN_PASSWORD");
    if (!ok)
      fprintf(stderr, "bloodwire: BLOODWIRE_ADMIN_PASSWORD must be 8 to 128 "
                      "characters.\n");
    return ok;
  }
  unsigned char key[32];
  randombytes_buf(key, sizeof key);
  bool ok = sodium_bin2hex(out, cap, key, sizeof key) != NULL;
  sodium_memzero(key, sizeof key);
  return ok;
}
static bool password_legacy(const char *record) {
  if (strlen(record) != 64)
    return false;
  for (const char *p = record; *p; p++)
    if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f')))
      return false;
  return true;
}
static bool password_verify(const char *record, const char *pass) {
  if (password_legacy(record))
    return strlen(pass) == 64 && !sodium_memcmp(record, pass, 64);
  return !crypto_pwhash_str_verify(record, pass, strlen(pass));
}
static bool directory(const char *path, bool create) {
  if (create && mkdir(path, 0700))
    return false;
  dir = open(path, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat st;
  if (dir < 0 || fstat(dir, &st) || st.st_uid != geteuid() ||
      (st.st_mode & 077) || flock(dir, LOCK_EX | LOCK_NB) || fchdir(dir))
    return false;
  if (!create)
    return true;
  char admin[crypto_pwhash_STRBYTES];
  if (!password_record(admin, sizeof admin) || !writefile("admin", admin)) {
    sodium_memzero(admin, sizeof admin);
    return false;
  }
  sodium_memzero(admin, sizeof admin);
  unsigned char key[32];
  char hex[65];
  randombytes_buf(key, 32);
  sodium_bin2hex(hex, sizeof hex, key, 32);
  return writefile("owner", hex);
}

// No shell, key arguments, inherited environment or tool diagnostics.
static bool tool(const char *input, char *const argv[], bool capture) {
  int in = memfd_create("input", MFD_CLOEXEC),
      out = memfd_create("output", MFD_CLOEXEC);
  bool ok = false;
  if (in < 0 || out < 0 ||
      write(in, input, strlen(input)) != (ssize_t)strlen(input) ||
      lseek(in, 0, SEEK_SET) < 0)
    goto done;
  pid_t pid = fork();
  if (!pid) {
    int null = open("/dev/null", O_WRONLY);
    if (dup2(in, 0) < 0 || dup2(out, 1) < 0 || dup2(null, 2) < 0)
      _exit(125);
    execve(argv[0], argv, (char *[]){"PATH=/usr/bin:/usr/sbin", NULL});
    _exit(126);
  }
  int status;
  if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
      WEXITSTATUS(status))
    goto done;
  ok = true;
  if (capture) {
    ok = lseek(out, 0, SEEK_SET) >= 0 && readfd(out, output);
    if (ok) {
      size_t size = strlen(output);
      while (size && output[size - 1] == 10)
        output[--size] = 0;
    }
  }
done:
  close(in);
  close(out);
  return ok;
}
#define RUN(...) tool("", (char *[]){__VA_ARGS__, NULL}, false)
static unsigned managed_index;
static const unsigned char *address_bytes(const struct sockaddr *sa) {
  if (sa->sa_family == AF_INET)
    return (const unsigned char *)&((const struct sockaddr_in *)sa)->sin_addr;
  return (const unsigned char *)&((const struct sockaddr_in6 *)sa)->sin6_addr;
}

// Read-only link diagnostics shared by the two adapters.
static bool ready(char *pools) {
  struct ifreq req = {.ifr_name = DEV};
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0)
    return false;
  bool ok = !ioctl(fd, SIOCGIFMTU, &req) && req.ifr_mtu == 1420;
  close(fd);
  struct ifaddrs *all = NULL;
  if (!ok || getifaddrs(&all))
    return false;
  while (pools && ok) {
    char *part = strsep(&pools, ","), *ip = strsep(&part, "/");
    int family = strchr(ip, ':') ? AF_INET6 : AF_INET;
    unsigned char expected[16];
    ok = false;
    if (!part || inet_pton(family, ip, expected) != 1)
      break;
    for (struct ifaddrs *it = all; it; it = it->ifa_next) {
      if (!it->ifa_addr || !it->ifa_netmask || !(it->ifa_flags & IFF_UP) ||
          it->ifa_addr->sa_family != family || !EQ(it->ifa_name, DEV))
        continue;
      int size = family == AF_INET ? 4 : 16;
      if (memcmp(address_bytes(it->ifa_addr), expected, size))
        continue;
      const unsigned char *mask = address_bytes(it->ifa_netmask);
      int bits = 0;
      for (int i = 0; i < size; i++)
        bits += __builtin_popcount(mask[i]);
      if (bits == atoi(part)) {
        ok = true;
        break;
      }
    }
  }
  freeifaddrs(all);
  return ok;
}
static bool key(const char *s) {
  unsigned char bytes[32];
  size_t n;
  return strlen(s) == 44 &&
         !sodium_base642bin(bytes, 32, s, 44, NULL, &n, NULL,
                            sodium_base64_VARIANT_ORIGINAL) &&
         n == 32 && !sodium_is_zero(bytes, 32);
}
static char password[LIMIT];
struct request {
  char name[1025];
  size_t size;
};
static void cleanup(void *cls, struct MHD_Connection *c, void **ctx,
                    enum MHD_RequestTerminationCode why) {
  free(*ctx);
  *ctx = NULL;
}
static enum MHD_Result respond(struct MHD_Connection *c, int status,
                               const char *type, const char *body) {
  struct MHD_Response *r = MHD_create_response_from_buffer(
      strlen(body), (void *)body, MHD_RESPMEM_MUST_COPY);
  if (!r)
    return MHD_NO;
  MHD_add_response_header(r, "Content-Type", type);
  MHD_add_response_header(r, "Cache-Control", "no-store");
  MHD_add_response_header(r, "X-Content-Type-Options", "nosniff");
  MHD_add_response_header(
      r, "Content-Security-Policy",
      "default-src 'none'; script-src 'unsafe-inline'; style-src "
      "'unsafe-inline'; img-src data: blob:; connect-src 'self'; "
      "frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
  enum MHD_Result result =
      status == 401 ? MHD_queue_basic_auth_fail_response(c, "Bloodwire", r)
                    : MHD_queue_response(c, status, r);
  MHD_destroy_response(r);
  return result;
}
static enum MHD_Result qr(struct MHD_Connection *c) {
  QRcode *q = QRcode_encodeString8bit(output, 0, QR_ECLEVEL_M);
  if (!q)
    return MHD_NO;
  char *svg = NULL;
  size_t n;
  FILE *f = open_memstream(&svg, &n);
  if (!f) {
    QRcode_free(q);
    return MHD_NO;
  }
  int w = q->width;
  fprintf(f,
          "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 %d %d' "
          "shape-rendering='crispEdges'><rect width='100%%' height='100%%' "
          "fill='white'/><path fill='black' d='",
          w + 8, w + 8);
  for (int y = 0; y < w; y++)
    for (int x = 0; x < w; x++)
      if (q->data[y * w + x] & 1)
        fprintf(f, "M%d %dh1v1h-1z", x + 4, y + 4);
  fputs("'/></svg>", f);
  fclose(f);
  QRcode_free(q);
  enum MHD_Result result = respond(c, 200, "image/svg+xml", svg);
  free(svg);
  return result;
}
// Dashboard network policy. The listener binds loopback by default. A
// non-loopback bind requires an explicit CIDR allowlist; requests from other
// sources are rejected before authentication.
struct admin_net {
  int family;
  unsigned char addr[16];
  int bits;
};
static struct admin_net admin_nets[64];
static size_t admin_net_count;
static char admin_hosts[1024];
static struct sockaddr_in admin_addr;

static bool parse_admin_net(const char *token, size_t len,
                            struct admin_net *out) {
  if (!len || len >= 64)
    return false;
  char buf[64];
  memcpy(buf, token, len);
  buf[len] = 0;
  char *slash = strchr(buf, '/');
  if (!slash)
    return false;
  *slash = 0;
  char *end = NULL;
  long bits = strtol(slash + 1, &end, 10);
  if (!end || *end || end == slash + 1)
    return false;
  int family, max, bytes;
  if (inet_pton(AF_INET, buf, out->addr) == 1) {
    family = AF_INET;
    max = 32;
    bytes = 4;
  } else if (inet_pton(AF_INET6, buf, out->addr) == 1) {
    family = AF_INET6;
    max = 128;
    bytes = 16;
  } else
    return false;
  if (bits < 0 || bits > max)
    return false;
  for (int i = bits / 8; i < bytes; i++) {
    unsigned char mask =
        (i == bits / 8 && bits % 8)
            ? (unsigned char)(0xff << (8 - bits % 8))
            : 0;
    if (out->addr[i] & (unsigned char)~mask)
      return false;
  }
  out->family = family;
  out->bits = (int)bits;
  return true;
}
static bool parse_admin_nets(const char *raw) {
  admin_net_count = 0;
  if (!raw || !*raw)
    return false;
  for (const char *p = raw; *p;) {
    while (*p == ',' || *p == ' ' || *p == '\t')
      p++;
    if (!*p)
      break;
    const char *end = p;
    while (*end && *end != ',' && *end != ' ' && *end != '\t')
      end++;
    if (admin_net_count >= sizeof admin_nets / sizeof admin_nets[0] ||
        !parse_admin_net(p, (size_t)(end - p), &admin_nets[admin_net_count]))
      return false;
    admin_net_count++;
    p = end;
  }
  return admin_net_count > 0;
}
static bool ip_in_admin_net(const unsigned char *ip, int family,
                            const struct admin_net *net) {
  if (family != net->family)
    return false;
  int bytes = family == AF_INET ? 4 : 16;
  for (int i = 0; i < bytes; i++) {
    if (i < net->bits / 8) {
      if (ip[i] != net->addr[i])
        return false;
    } else if (i == net->bits / 8 && net->bits % 8) {
      unsigned char mask = (unsigned char)(0xff << (8 - net->bits % 8));
      if ((ip[i] & mask) != (net->addr[i] & mask))
        return false;
    } else
      break;
  }
  return true;
}
static bool admin_source_allowed(struct MHD_Connection *c) {
  const union MHD_ConnectionInfo *info =
      MHD_get_connection_info(c, MHD_CONNECTION_INFO_CLIENT_ADDRESS);
  if (!info || !info->client_addr)
    return false;
  const struct sockaddr *sa = info->client_addr;
  const unsigned char *ip;
  int family;
  if (sa->sa_family == AF_INET) {
    ip = (const unsigned char *)&((const struct sockaddr_in *)sa)->sin_addr;
    family = AF_INET;
  } else if (sa->sa_family == AF_INET6) {
    const unsigned char *v6 =
        ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;
    static const unsigned char mapped[12] = {0, 0, 0, 0, 0,    0,
                                             0, 0, 0, 0, 0xff, 0xff};
    if (!memcmp(v6, mapped, 12)) {
      ip = v6 + 12;
      family = AF_INET;
    } else {
      ip = v6;
      family = AF_INET6;
    }
  } else
    return false;
  for (size_t i = 0; i < admin_net_count; i++)
    if (ip_in_admin_net(ip, family, &admin_nets[i]))
      return true;
  return false;
}
static bool configured_host_allowed(const char *host, const char *hostname) {
  if (!admin_hosts[0])
    return false;
  for (const char *p = admin_hosts; *p;) {
    while (*p == ',' || *p == ' ' || *p == '\t')
      p++;
    if (!*p)
      break;
    const char *end = p;
    while (*end && *end != ',' && *end != ' ' && *end != '\t')
      end++;
    size_t n = (size_t)(end - p);
    if ((n == strlen(host) && !strncasecmp(p, host, n)) ||
        (n == strlen(hostname) && !strncasecmp(p, hostname, n)))
      return true;
    p = end;
  }
  return false;
}
static bool admin_host_allowed(const char *host) {
  if (!host || !*host || strlen(host) >= 256)
    return false;
  for (const char *p = host; *p; p++)
    if ((unsigned char)*p <= 0x20 || (unsigned char)*p >= 0x7f ||
        *p == '/' || *p == '\\' || *p == '@' || *p == '?' || *p == '#')
      return false;
  char hostname[256];
  const char *port = NULL;
  size_t n;
  if (host[0] == '[') {
    const char *close = strchr(host, ']');
    if (!close)
      return false;
    n = (size_t)(close - host - 1);
    if (!n || n >= sizeof hostname)
      return false;
    memcpy(hostname, host + 1, n);
    if (close[1]) {
      if (close[1] != ':')
        return false;
      port = close + 2;
    }
  } else {
    const char *colon = strchr(host, ':');
    if (colon && strchr(colon + 1, ':'))
      return false;
    n = colon ? (size_t)(colon - host) : strlen(host);
    if (!n || n >= sizeof hostname)
      return false;
    memcpy(hostname, host, n);
    if (colon)
      port = colon + 1;
  }
  if (port && (!*port || strspn(port, "0123456789") != strlen(port)))
    return false;
  hostname[n] = 0;
  if (!strcasecmp(hostname, "localhost") || EQ(hostname, "127.0.0.1") ||
      EQ(hostname, "::1"))
    return true;
  unsigned char ip[16];
  int family;
  if (inet_pton(AF_INET, hostname, ip) == 1)
    family = AF_INET;
  else if (inet_pton(AF_INET6, hostname, ip) == 1)
    family = AF_INET6;
  else
    return configured_host_allowed(host, hostname);
  for (size_t i = 0; i < admin_net_count; i++)
    if (ip_in_admin_net(ip, family, &admin_nets[i]))
      return true;
  return configured_host_allowed(host, hostname);
}
static bool admin_setup(void) {
  const char *bind = getenv("BLOODWIRE_ADMIN_BIND");
  const char *iface = getenv("BLOODWIRE_ADMIN_INTERFACE");
  const char *nets = getenv("BLOODWIRE_ADMIN_ALLOWED_NETWORKS");
  const char *hosts = getenv("BLOODWIRE_ADMIN_HOSTS");
  if ((!bind || !*bind) && iface && *iface)
    bind = iface;
  admin_addr = (struct sockaddr_in){.sin_family = AF_INET,
                                    .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                                    .sin_port = htons(51821)};
  bool loopback = true;
  if (bind && *bind) {
    if (EQ(bind, "eth0")) {
      struct ifreq req = {.ifr_name = "eth0"};
      int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
      if (fd < 0 || ioctl(fd, SIOCGIFADDR, &req)) {
        if (fd >= 0)
          close(fd);
        return false;
      }
      close(fd);
      admin_addr.sin_addr = ((struct sockaddr_in *)&req.ifr_addr)->sin_addr;
      if (admin_addr.sin_addr.s_addr == INADDR_ANY)
        return false;
      loopback = false;
    } else {
      if (inet_pton(AF_INET, bind, &admin_addr.sin_addr) != 1)
        return false;
      loopback = (ntohl(admin_addr.sin_addr.s_addr) >> 24) == 127;
    }
  }
  if (nets && *nets) {
    if (!parse_admin_nets(nets))
      return false;
  } else if (!loopback) {
    fprintf(stderr, "bloodwire: set BLOODWIRE_ADMIN_ALLOWED_NETWORKS (CIDRs) "
                    "for a non-loopback dashboard listener.\n");
    return false;
  } else if (!parse_admin_nets("127.0.0.0/8,::1/128"))
    return false;
  if (hosts && *hosts) {
    if (strlen(hosts) >= sizeof admin_hosts)
      return false;
    strcpy(admin_hosts, hosts);
  }
  return true;
}
static enum MHD_Result handle(void *cls, struct MHD_Connection *c,
                              const char *url, const char *method,
                              const char *version, const char *data,
                              size_t *len, void **ctx) {
  if (!admin_source_allowed(c))
    return respond(c, 403, "text/plain", "Forbidden");
  const char *host = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Host");
  if (!admin_host_allowed(host))
    return respond(c, 403, "text/plain", "Forbidden");
  if (!*ctx) {
    // Single MHD event loop. Limit failed attempts without delaying valid
    // users.
    static time_t window;
    static unsigned failures;
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now))
      return MHD_NO;
    if (now.tv_sec - window >= 30) {
      window = now.tv_sec;
      failures = 0;
    }

    char *pass = NULL, *user = MHD_basic_auth_get_username_password(c, &pass);
    bool ok = user && EQ(user, "admin") && pass &&
              password_verify(password, pass);
    if (user)
      MHD_free(user);
    if (pass) {
      sodium_memzero(pass, strlen(pass));
      MHD_free(pass);
    }
    if (!ok) {
      if (failures >= 10)
        return respond(c, 429, "text/plain", "Try again later");
      ++failures;
      return respond(c, 401, "text/plain", "Authentication required");
    }
    *ctx = calloc(1, sizeof(struct request));
    return *ctx ? MHD_YES : MHD_NO;
  }
  struct request *req = *ctx;
  if (*len) {
    if (*len > sizeof req->name - 1 - req->size || memchr(data, 0, *len))
      return MHD_NO;
    memcpy(req->name + req->size, data, *len);
    req->size += *len;
    *len = 0;
    return MHD_YES;
  }
  char msg[1040];
  if (EQ(method, "GET") && EQ(url, "/"))
    return respond(c, 200, "text/html; charset=utf-8", (char *)ui_index_html);
  if (EQ(method, "GET") && EQ(url, "/health"))
    strcpy(msg, "health");
  else if (EQ(method, "GET") && EQ(url, "/api"))
    strcpy(msg, "api");
  else {
    const char *header =
        MHD_lookup_connection_value(c, MHD_HEADER_KIND, "X-Bloodwire");
    const char *origin =
        MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Origin");
    char expected[320];
    if (snprintf(expected, sizeof expected, "http://%s", host) >=
            (int)sizeof expected ||
        (origin && !EQ(origin, expected)) || !EQ(method, "POST") || !header ||
        !EQ(header, "1") || !req->size ||
        !(EQ(url, "/rename") || EQ(url, "/rotate") || EQ(url, "/settings") ||
          EQ(url, "/backup") || EQ(url, "/reconcile") || EQ(url, "/config") ||
          EQ(url, "/qr") || EQ(url, "/add") || EQ(url, "/profile") ||
          EQ(url, "/policy") || EQ(url, "/revoke") || EQ(url, "/pause") ||
          EQ(url, "/resume")))
      return respond(c, 403, "text/plain", "Forbidden");
    snprintf(msg, sizeof msg, "%s/%s", url + 1, req->name);
  }
  if (send(channel, msg, strlen(msg), MSG_NOSIGNAL) < 0)
    return MHD_NO;
  ssize_t n = recv(channel, output, LIMIT - 1, 0);
  if (n <= 0 || output[0] != '1')
    return respond(c, EQ(url, "/health") ? 503 : 400, "text/plain",
                   "Request rejected");
  memmove(output, output + 1, n - 1);
  output[n - 1] = 0;
  if (EQ(url, "/qr"))
    return qr(c);
  return respond(c, 200, EQ(url, "/api") ? "application/json" : "text/plain",
                 output);
}
static void web(pid_t parent) {
  char jail[] = ".empty-XXXXXX";
  if (prctl(PR_SET_PDEATHSIG, SIGTERM) || getppid() != parent ||
      !load("admin", password) ||
      !(password_legacy(password) ||
        !strncmp(password, "$argon2id$", 10)) ||
      !admin_setup() || !mkdtemp(jail) || chroot(jail) || chdir("/") ||
      unlinkat(dir, jail, AT_REMOVEDIR))
    _exit(1);
  close(dir);
  // A single-ID user namespace cannot map nobody. Drop every capability there
  // too.
  if (geteuid() == 0) {
    if (setgroups(0, NULL) && errno != EPERM)
      _exit(1);
    if (setgid(65534) == 0) {
      if (setuid(65534))
        _exit(1);
    } else if (errno != EINVAL)
      _exit(1);
  }
  struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
  struct __user_cap_data_struct caps[2] = {{0}};
  if (syscall(SYS_capset, &h, caps) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
      prctl(PR_SET_DUMPABLE, 0) || prctl(PR_SET_PDEATHSIG, SIGTERM) ||
      getppid() != parent)
    _exit(1);
  struct MHD_Daemon *d = MHD_start_daemon(
      MHD_USE_INTERNAL_POLLING_THREAD, 51821, NULL, NULL, handle, NULL,
      MHD_OPTION_SOCK_ADDR, &admin_addr, MHD_OPTION_CONNECTION_TIMEOUT, 10u,
      MHD_OPTION_CONNECTION_LIMIT, 32u, MHD_OPTION_NOTIFY_COMPLETED, cleanup,
      NULL, MHD_OPTION_END);
  if (!d || send(channel, "!", 1, MSG_NOSIGNAL) != 1)
    _exit(1);
  for (;;)
    pause();
}
static bool spawn(void) {
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
    return false;
  pid_t parent = getpid(), pid = fork();
  if (pid < 0)
    return false;
  if (!pid) {
    close(pair[0]);
    channel = pair[1];
    web(parent);
    _exit(1);
  }
  close(pair[1]);
  channel = pair[0];
  char ready;
  return recv(channel, &ready, 1, 0) == 1 && ready == '!';
}
static char **args;
static bool dispatch(char *op, char *s) {
  if (EQ(op, "arg"))
    return put(args[atoi(s)]);
  if (EQ(op, "start")) {
    umask(077);
    // Only init/reset-admin consume the chosen password. Never carry it into
    // the long-running manager or its unprivileged web child.
    if (!args[0] || (!EQ(args[0], "init") && !EQ(args[0], "reset-admin")))
      unsetenv("BLOODWIRE_ADMIN_PASSWORD");
    const char *backend = getenv("BLOODWIRE_BACKEND");
#ifdef BW_NETLINK
    if (backend && !EQ(backend, "tools") && !EQ(backend, "netlink"))
      return false;
    direct = !backend || EQ(backend, "netlink");
#ifdef BW_STANDALONE
    if (!direct)
      return false;
#endif
#else
    if (backend && !EQ(backend, "tools"))
      return false;
#endif
    struct rlimit r = {0, 0};
    return sodium_init() >= 0 && !setrlimit(RLIMIT_CORE, &r) &&
           !prctl(PR_SET_DUMPABLE, 0);
  }
  if (EQ(op, "print"))
    return write(1, s, strlen(s)) == (ssize_t)strlen(s);
  if (EQ(op, "reset-admin")) {
    char record[crypto_pwhash_STRBYTES], temp[48];
    if (!password_record(record, sizeof record))
      return false;
    snprintf(temp, sizeof temp, ".admin-%08x", randombytes_random());
    bool ok = writefile(temp, record);
    sodium_memzero(record, sizeof record);
    if (!ok)
      return false;
    if (rename(temp, "admin")) {
      unlink(temp);
      return false;
    }
    return !fsync(dir);
  }
  if (EQ(op, "open") || EQ(op, "create"))
    return directory(s, EQ(op, "create"));
  if (EQ(op, "fork"))
    return spawn();
  if (EQ(op, "load"))
    return load("state.json", state) && put(state);
  if (EQ(op, "snapshot-owner")) {
    char path[4096];
    if (snprintf(path, sizeof path, "%s/owner", s) >= (int)sizeof path)
      return false;
    return load(path, output) && strlen(output) == 64;
  }
  if (EQ(op, "snapshot"))
    return snapshot(s);
  if (EQ(op, "local-backup")) {
    char name[80];
    snprintf(name, sizeof name, "backup-%lld-%08x.json", (long long)time(NULL),
             randombytes_random());
    return backup(name, s) && put(name);
  }
  if (EQ(op, "backup"))
    return backup(s, state);
  if (EQ(op, "file"))
    return load(s, output);
  if (EQ(op, "save"))
    return save(s);
  if (EQ(op, "random-prefix")) {
    unsigned char id[5];
    randombytes_buf(id, sizeof id);
    return sodium_bin2hex(output, LIMIT, id, sizeof id) != NULL;
  }
  if (EQ(op, "key"))
    return key(s);
#ifdef BW_NETLINK
  if (direct && EQ(op, "backend"))
    return put("netlink");
  if (direct && (EQ(op, "gen") || EQ(op, "psk") || EQ(op, "pub")))
    return nl_keys(op, s, output);
#endif
  if (EQ(op, "backend"))
    return put("tools");
  if (EQ(op, "gen") || EQ(op, "psk"))
    return tool("", (char *[]){WG, EQ(op, "gen") ? "genkey" : "genpsk", NULL},
                true);
  if (EQ(op, "pub"))
    return tool(s, (char *[]){WG, "pubkey", NULL}, true);
  if (EQ(op, "owner"))
    return load("owner", output);
  if (EQ(op, "link")) {
    managed_index = if_nametoindex(DEV);
    if (!managed_index)
      return put("absent");
#ifdef BW_NETLINK
    if (direct)
      return nl_probe(DEV, managed_index) &&
             link_owner(managed_index, output, LIMIT);
#endif
    return RUN(WG, "show", DEV, "public-key") &&
           tool("", (char *[]){IP, "-j", "link", "show", "dev", DEV, NULL},
                true);
  }
  if (EQ(op, "create-link")) {
#ifdef BW_NETLINK
    if (direct) {
      if (!link_create(DEV, s))
        return false;
    } else
#endif
        if (!RUN(IP, "link", "add", DEV, "type", "wireguard") ||
            !RUN(IP, "link", "set", DEV, "alias", s))
      return false;
    managed_index = if_nametoindex(DEV);
    return managed_index != 0;
  }
  if (EQ(op, "address")) {
    if (!managed_index || managed_index != if_nametoindex(DEV))
      return false;
#ifdef BW_NETLINK
    if (direct)
      return link_address(managed_index, s);
#endif
    return RUN(IP, "address", "replace", s, "dev", DEV);
  }
  if ((EQ(op, "apply") || EQ(op, "up") || EQ(op, "stats") || EQ(op, "listen") ||
       EQ(op, "ready")) &&
      (!managed_index || managed_index != if_nametoindex(DEV)))
    return false;
  if (EQ(op, "ready"))
    return ready(s);
  if (EQ(op, "listen")) {
    char *end;
    unsigned long port = strtoul(s, &end, 10);
    if (*end || !port || port > 65535)
      return false;
#ifdef BW_NETLINK
    if (direct)
      return nl_listen(DEV, managed_index, port);
#endif
    return RUN(WG, "set", DEV, "listen-port", s);
  }
  if (EQ(op, "apply")) {
#ifdef BW_NETLINK
    if (direct) {
      if (nl_sync(DEV, managed_index, s))
        return true;
    } else
#endif
        if (tool(s, (char *[]){WG, "syncconf", DEV, "/dev/stdin", NULL}, false))
      return true;
    // A failed revoke must not silently leave a stale authorized peer.
    if (managed_index == if_nametoindex(DEV)) {
#ifdef BW_NETLINK
      if (direct)
        link_set(managed_index, false);
      else
#endif
        RUN(IP, "link", "set", DEV, "down");
    }
    return false;
  }
  if (EQ(op, "up")) {
#ifdef BW_NETLINK
    if (direct)
      return link_set(managed_index, true);
#endif
    return RUN(IP, "link", "set", DEV, "mtu", "1420", "up");
  }
  if (EQ(op, "stats")) {
#ifdef BW_NETLINK
    if (direct)
      return nl_stats(DEV, managed_index, output, LIMIT);
#endif
    if (!tool("", (char *[]){WG, "show", DEV, "dump", NULL}, true))
      return false;
    // Keep public identity and listen port. Strip private keys and PSKs.
    char *rows = strchr(output, '\n');
    char *pub = strchr(output, '\t');
    if (!pub)
      return false;
    ++pub;
    char *port = strchr(pub, '\t');
    if (!port)
      return false;
    char *endport = strchr(port + 1, '\t');
    if (!endport || (rows && endport > rows))
      return false;
    size_t len = endport - pub;
    memmove(output, pub, len);
    if (!rows) {
      output[len] = 0;
      return true;
    }
    memmove(output + len, rows, strlen(rows) + 1);
    for (char *line = output + len + 1; line;) {
      char *tab = strchr(line, '\t');
      if (!tab)
        return false;
      char *end = strchr(tab + 1, '\t');
      if (!end)
        return false;
      memset(tab + 1, '-', end - tab - 1);
      char *next = strchr(end, '\n');
      line = next ? next + 1 : NULL;
    }
    return true;
  }
  if (EQ(op, "next")) {
    ssize_t n = recv(channel, output, 1040, MSG_TRUNC);
    if (n < 1 || n > 1039 || memchr(output, 0, n))
      return false;
    output[n] = 0;
    for (ssize_t i = 0; i < n; i++)
      if ((unsigned char)output[i] >= 128)
        return put("invalid");
    return true;
  }
  if (EQ(op, "reply")) {
    struct iovec iov[] = {{*s ? "1" : "0", 1}, {s, strlen(s)}};
    struct msghdr m = {.msg_iov = iov, .msg_iovlen = 2};
    return sendmsg(channel, &m, MSG_NOSIGNAL) > 0;
  }
  return false;
}
uint64_t bw_call(const char *operation, size_t n, const char *data,
                 size_t len) {
  char op[32];
  output[0] = 0;
  if (n >= sizeof op || len >= LIMIT || (len && memchr(data, 0, len)))
    return 0;
  memcpy(op, operation, n);
  op[n] = 0;
  char *s = calloc(len + 1, 1);
  if (!s)
    return 0;
  if (len)
    memcpy(s, data, len);
  bool ok = dispatch(op, s);
  sodium_memzero(s, len);
  free(s);
  if (!ok)
    return 0;
  if (!*output)
    put("ok");
  return strlen(output);
}
void bw_read(char *p, size_t n) {
  if (n)
    memcpy(p, output, n);
}
#include "bw.h"
int main(int argc, char **argv) {
  // Do not carry caller-owned descriptors into the web jail or subprocesses.
  if (syscall(SYS_close_range, 3, ~0U, 0))
    return 1;
  for (int fd = 0; fd < 3; fd++) {
    if (fcntl(fd, F_GETFD) < 0 && open("/dev/null", O_RDWR) != fd)
      return 1;
  }
  args = argv + 1;
  if (!dispatch("start", "") || bw_main(argc - 1) || blood_last_trap_code()) {
    fprintf(stderr, "bloodwire: failed. Check arguments, permissions, state, "
                    "tools and interface ownership.\n");
    return 1;
  }
  return 0;
}
