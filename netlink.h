#pragma once
#include <stdbool.h>
#include <stddef.h>

bool nl_keys(const char *op, const char *input, char *out);
bool nl_probe(const char *name, unsigned index);
bool nl_sync(const char *name, unsigned index, char *plan);
bool nl_stats(const char *name, unsigned index, char *buf, size_t cap);
bool nl_listen(const char *name, unsigned index, unsigned port);
