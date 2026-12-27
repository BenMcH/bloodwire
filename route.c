// Linux route Netlink operations. Never change the default route, sysctls,
// or unrelated links. The caller verifies the saved ownership marker.
#include "route.h"
#include "wireguard.h"
#include <netlink/route/addr.h>
#include <netlink/route/link.h>
#include <stdio.h>
#include <string.h>

static struct nl_sock *open_route(void) {
  struct nl_sock *sock = nl_socket_alloc();
  if (!sock)
    return NULL;
  if (nl_connect(sock, NETLINK_ROUTE) < 0) {
    nl_socket_free(sock);
    return NULL;
  }
  return sock;
}

bool link_owner(unsigned index, char *out, size_t cap) {
  struct nl_sock *sock = open_route();
  if (!sock)
    return false;
  bool ok = false;
  struct rtnl_link *link = NULL;
  if (index && rtnl_link_get_kernel(sock, index, NULL, &link) == 0) {
    const char *alias = rtnl_link_get_ifalias(link);
    if (alias && strlen(alias) == 64 &&
        strspn(alias, "0123456789abcdef") == 64) {
      int n = snprintf(out, cap, "[{\"ifalias\":\"%s\"}]", alias);
      ok = n > 0 && (size_t)n < cap;
    }
    rtnl_link_put(link);
  }
  nl_socket_free(sock);
  return ok;
}

static bool update_link(unsigned index, const char *owner, bool up) {
  struct nl_sock *sock = open_route();
  if (!sock)
    return false;
  bool ok = false;
  struct rtnl_link *link = NULL, *change = rtnl_link_alloc();
  if (index && change && rtnl_link_get_kernel(sock, index, NULL, &link) == 0) {
    if (owner)
      rtnl_link_set_ifalias(change, owner);
    else if (up) {
      rtnl_link_set_mtu(change, 1420);
      rtnl_link_set_flags(change, IFF_UP);
    } else
      rtnl_link_unset_flags(change, IFF_UP);
    ok = rtnl_link_change(sock, link, change, 0) == 0;
    rtnl_link_put(link);
  }
  if (change)
    rtnl_link_put(change);
  nl_socket_free(sock);
  return ok;
}

bool link_create(const char *name, const char *owner) {
  if (wg_add_device(name))
    return false;
  unsigned index = if_nametoindex(name);
  if (update_link(index, owner, false))
    return true;
  if (index && if_nametoindex(name) == index)
    wg_del_device(name);
  return false;
}

bool link_set(unsigned index, bool up) { return update_link(index, NULL, up); }

bool link_address(unsigned index, const char *pool) {
  struct nl_sock *sock = open_route();
  if (!sock)
    return false;
  struct nl_addr *ip = NULL;
  struct rtnl_addr *addr = rtnl_addr_alloc();
  bool ok = false;
  if (index && addr && nl_addr_parse(pool, AF_UNSPEC, &ip) == 0) {
    rtnl_addr_set_ifindex(addr, index);
    if (rtnl_addr_set_local(addr, ip) == 0) {
      rtnl_addr_set_prefixlen(addr, nl_addr_get_prefixlen(ip));
      ok = rtnl_addr_add(sock, addr, NLM_F_CREATE | NLM_F_REPLACE) == 0;
    }
  }
  if (addr)
    rtnl_addr_put(addr);
  if (ip)
    nl_addr_put(ip);
  nl_socket_free(sock);
  return ok;
}
