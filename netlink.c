// Generic Netlink framing, multipart handling and key operations are provided
// by WireGuard's official embeddable-wg-library. Only the manager calls this.
#define _GNU_SOURCE
#include "netlink.h"
#include "wireguard.h"
#include <arpa/inet.h>
#include <inttypes.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool nl_keys(const char *op, const char *input, char *out) {
  wg_key secret = {0}, result = {0};
  bool ok = true;
  if (!strcmp(op, "pub")) {
    ok = wg_key_from_base64(secret, input) == 0;
    if (ok)
      wg_generate_public_key(result, secret);
  } else if (!strcmp(op, "gen")) {
    wg_generate_private_key(result);
  } else {
    wg_generate_preshared_key(result);
  }
  if (ok)
    wg_key_to_base64(out, result);
  sodium_memzero(secret, sizeof secret);
  sodium_memzero(result, sizeof result);
  return ok;
}

static void release(wg_device *dev) {
  if (!dev)
    return;
  sodium_memzero(dev->private_key, sizeof(wg_key));
  wg_peer *p;
  wg_for_each_peer(dev, p) sodium_memzero(p->preshared_key, sizeof(wg_key));
  wg_free_device(dev);
}

bool nl_probe(const char *name, unsigned index) {
  wg_device *dev = NULL;
  bool ok = !wg_get_device(&dev, name) && dev->ifindex == index;
  release(dev);
  return ok;
}

static wg_peer *append(wg_device *d) {
  wg_peer *p = calloc(1, sizeof *p);
  if (!p)
    return NULL;
  if (d->last_peer)
    d->last_peer->next_peer = p;
  else
    d->first_peer = p;
  d->last_peer = p;
  p->flags = WGPEER_HAS_PUBLIC_KEY;
  return p;
}

static wg_peer *find(wg_device *d, const wg_key key) {
  wg_peer *p;
  wg_for_each_peer(d,
                   p) if (!memcmp(p->public_key, key, sizeof(wg_key))) return p;
  return NULL;
}

static bool parse_peer(wg_device *d, char *row) {
  char *pub = strsep(&row, "\t"), *psk = strsep(&row, "\t");
  wg_peer *p = append(d);
  if (!p || !row || !psk || wg_key_from_base64(p->public_key, pub) ||
      wg_key_from_base64(p->preshared_key, psk))
    return false;
  p->flags |= WGPEER_HAS_PRESHARED_KEY | WGPEER_REPLACE_ALLOWEDIPS;
  while (row) {
    char *addr = strsep(&row, ",");
    wg_allowedip *a = calloc(1, sizeof *a);
    if (!a)
      return false;
    if (p->last_allowedip)
      p->last_allowedip->next_allowedip = a;
    else
      p->first_allowedip = a;
    p->last_allowedip = a;
    a->family = strchr(addr, ':') ? AF_INET6 : AF_INET;
    a->cidr = a->family == AF_INET6 ? 128 : 32;
    if (inet_pton(a->family, addr, &a->ip6) != 1)
      return false;
  }
  return true;
}

// Do not use REPLACE_PEERS. Explicit removals preserve existing sessions and
// learned endpoints across restarts and unrelated edits.
bool nl_sync(const char *name, unsigned index, char *plan) {
  wg_device *live = NULL, *change = calloc(1, sizeof *change);
  bool ok = false;
  if (!change || wg_get_device(&live, name) || live->ifindex != index)
    goto done;
  snprintf(change->name, sizeof change->name, "%s", name);
  char *header = strsep(&plan, "\n"), *priv = strsep(&header, "\t");
  if (!header || wg_key_from_base64(change->private_key, priv))
    goto done;
  char *end;
  unsigned long port = strtoul(header, &end, 10);
  if (*end || !port || port > 65535)
    goto done;
  change->listen_port = port;
  if (port != live->listen_port)
    change->flags |= WGDEVICE_HAS_LISTEN_PORT;
  if (sodium_memcmp(change->private_key, live->private_key, sizeof(wg_key)))
    change->flags |= WGDEVICE_HAS_PRIVATE_KEY;
  while (plan) {
    if (!parse_peer(change, strsep(&plan, "\n")))
      goto done;
    wg_peer *p = change->last_peer, *existing = find(live, p->public_key);
    if (existing && !sodium_memcmp(existing->preshared_key, p->preshared_key,
                                   sizeof(wg_key)))
      p->flags &= ~WGPEER_HAS_PRESHARED_KEY;
  }
  wg_peer *old;
  wg_for_each_peer(live, old) {
    if (find(change, old->public_key))
      continue;
    wg_peer *removed = append(change);
    if (!removed)
      goto done;
    memcpy(removed->public_key, old->public_key, sizeof(wg_key));
    removed->flags |= WGPEER_REMOVE_ME;
  }
  ok = if_nametoindex(name) == index && !wg_set_device(change);
done:
  release(change);
  release(live);
  return ok;
}

// Export only public identity, host routes, handshake and byte counters.
bool nl_stats(const char *name, unsigned index, char *buf, size_t cap) {
  wg_device *d = NULL;
  bool ok = false;
  if (wg_get_device(&d, name) || d->ifindex != index)
    goto done;
  FILE *f = fmemopen(buf, cap, "w");
  if (!f)
    goto done;
  wg_key_b64_string key;
  wg_key_to_base64(key, d->public_key);
  fprintf(f, "%s\t%u", key, d->listen_port);
  wg_peer *p;
  wg_for_each_peer(d, p) {
    wg_key_to_base64(key, p->public_key);
    fprintf(f, "\n%s\t-\t-\t", key);
    wg_allowedip *a;
    wg_for_each_allowedip(p, a) {
      char ip[INET6_ADDRSTRLEN];
      if (!inet_ntop(a->family, &a->ip6, ip, sizeof ip)) {
        fclose(f);
        goto done;
      }
      fprintf(f, "%s%s/%u", a == p->first_allowedip ? "" : ",", ip, a->cidr);
    }
    fprintf(f, "\t%" PRId64 "\t%" PRIu64 "\t%" PRIu64 "\toff",
            p->last_handshake_time.tv_sec, p->rx_bytes, p->tx_bytes);
  }
  ok = !fflush(f) && !ferror(f) && (size_t)ftell(f) < cap - 1;
  if (fclose(f))
    ok = false;
done:
  release(d);
  return ok;
}

bool nl_listen(const char *name, unsigned index, unsigned port) {
  wg_device change = {.flags = WGDEVICE_HAS_LISTEN_PORT, .listen_port = port};
  snprintf(change.name, sizeof change.name, "%s", name);
  return if_nametoindex(name) == index && wg_set_device(&change) == 0;
}
