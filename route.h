#pragma once
#include <stdbool.h>
#include <stddef.h>

bool link_owner(unsigned index, char *out, size_t cap);
bool link_create(const char *name, const char *owner);
bool link_set(unsigned index, bool up);
bool link_address(unsigned index, const char *pool);
