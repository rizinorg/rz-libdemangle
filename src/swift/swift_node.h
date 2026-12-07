// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef SWIFT_NODE_H
#define SWIFT_NODE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "demangler_util.h"
#include "swift_const.h"

/* ------------------------------------------------------------------------ */
/* String slice                                                             */
/* ------------------------------------------------------------------------ */

/** Non owning, non NUL terminated string view. */
typedef struct swift_str_s {
	const char *ptr;
	size_t len;
} SwiftStr;

SwiftStr swift_str(const char *cstr);
SwiftStr swift_str_n(const char *ptr, size_t len);
bool swift_str_eq(SwiftStr a, SwiftStr b);
bool swift_str_eq_c(SwiftStr a, const char *cstr);
bool swift_str_starts_with(SwiftStr s, const char *prefix);
bool swift_str_ends_with(SwiftStr s, const char *suffix);
SwiftStr swift_str_substr(SwiftStr s, size_t start, size_t len);
SwiftStr swift_str_drop_front(SwiftStr s, size_t n);
SwiftStr swift_str_drop_back(SwiftStr s, size_t n);
/** Index of the first occurrence of c, or SIZE_MAX. */
size_t swift_str_find_char(SwiftStr s, char c);
/** Index of the first occurrence of needle, or SIZE_MAX. */
size_t swift_str_find(SwiftStr s, const char *needle);

/* ------------------------------------------------------------------------ */
/* Arena allocator                                                          */
/* ------------------------------------------------------------------------ */

typedef struct swift_arena_slab_s SwiftArenaSlab;

/**
 * Bump allocator. All nodes and their payloads belong to an arena and are
 * released all at once with swift_arena_fini().
 * Allocation failures and internal consistency errors set `failed`; the
 * demangling entry points check it and discard the (partial) result.
 */
typedef struct swift_arena_s {
	SwiftArenaSlab *slab;
	char *cur;
	char *end;
	size_t slab_size;
	bool failed;
} SwiftArena;

void swift_arena_init(SwiftArena *arena);
void swift_arena_fini(SwiftArena *arena);
void *swift_arena_alloc(SwiftArena *arena, size_t size);
/** Grows (or moves) an array allocated in the arena. */
void *swift_arena_grow(SwiftArena *arena, void *ptr, size_t elem_size, size_t *capacity, size_t used, size_t min_growth);
/** Copies a string into the arena (NUL terminated). */
char *swift_arena_strndup(SwiftArena *arena, const char *str, size_t len);
/** Marks the current demangling as failed. */
#define swift_arena_fail(arena) (arena)->failed = true

/* ------------------------------------------------------------------------ */
/* Arena backed char vector                                                 */
/* ------------------------------------------------------------------------ */

typedef struct swift_char_vec_s {
	char *data;
	size_t len;
	size_t cap;
} SwiftCharVec;

void swift_char_vec_init(SwiftCharVec *v, SwiftArena *arena, size_t capacity);
void swift_char_vec_push(SwiftCharVec *v, SwiftArena *arena, char c);
void swift_char_vec_append(SwiftCharVec *v, SwiftArena *arena, SwiftStr str);
void swift_char_vec_append_c(SwiftCharVec *v, SwiftArena *arena, const char *str);
void swift_char_vec_append_int(SwiftCharVec *v, SwiftArena *arena, int64_t number);
void swift_char_vec_append_uint(SwiftCharVec *v, SwiftArena *arena, uint64_t number);
SwiftStr swift_char_vec_str(const SwiftCharVec *v);

/* ------------------------------------------------------------------------ */
/* Heap string builder (used by the printer)                                */
/* ------------------------------------------------------------------------ */

typedef struct swift_strbuf_s {
	char *data;
	size_t len;
	size_t cap;
	bool oom;
} SwiftStrBuf;

void swift_strbuf_init(SwiftStrBuf *sb);
void swift_strbuf_fini(SwiftStrBuf *sb);
void swift_strbuf_append_n(SwiftStrBuf *sb, const char *str, size_t len);
void swift_strbuf_append(SwiftStrBuf *sb, const char *str);
void swift_strbuf_append_str(SwiftStrBuf *sb, SwiftStr str);
void swift_strbuf_append_char(SwiftStrBuf *sb, char c);
void swift_strbuf_append_uint(SwiftStrBuf *sb, uint64_t n);
void swift_strbuf_append_int(SwiftStrBuf *sb, int64_t n);
void swift_strbuf_append_hex(SwiftStrBuf *sb, uint64_t n);
void swift_strbuf_truncate(SwiftStrBuf *sb, size_t len);
SwiftStr swift_strbuf_str(const SwiftStrBuf *sb);
/** Returns the heap string (caller owns it) and resets the buffer. */
char *swift_strbuf_detach(SwiftStrBuf *sb);

/* ------------------------------------------------------------------------ */
/* Nodes                                                                    */
/* ------------------------------------------------------------------------ */

typedef enum swift_payload_kind_e {
	SWIFT_PAYLOAD_NONE = 0, /* no payload, maybe children */
	SWIFT_PAYLOAD_TEXT,
	SWIFT_PAYLOAD_INDEX,
} SwiftPayloadKind;

typedef struct swift_node_s SwiftNode;
struct swift_node_s {
	SwiftNodeKind kind;
	SwiftPayloadKind payload;
	SwiftStr text; /* NUL terminated, arena allocated */
	uint64_t index;
	SwiftNode **children;
	size_t num_children;
	size_t cap_children;
};

SwiftNode *swift_node_new(SwiftArena *arena, SwiftNodeKind kind);
SwiftNode *swift_node_new_index(SwiftArena *arena, SwiftNodeKind kind, uint64_t index);
SwiftNode *swift_node_new_text(SwiftArena *arena, SwiftNodeKind kind, SwiftStr text);
SwiftNode *swift_node_new_cstr(SwiftArena *arena, SwiftNodeKind kind, const char *text);

static inline bool swift_node_has_text(const SwiftNode *n) {
	return n->payload == SWIFT_PAYLOAD_TEXT;
}
static inline bool swift_node_has_index(const SwiftNode *n) {
	return n->payload == SWIFT_PAYLOAD_INDEX;
}
static inline size_t swift_node_num_children(const SwiftNode *n) {
	return n->num_children;
}
static inline bool swift_node_has_children(const SwiftNode *n) {
	return n->num_children != 0;
}
/** Returns the child at index, or NULL when out of range. */
static inline SwiftNode *swift_node_child(const SwiftNode *n, size_t index) {
	return index < n->num_children ? n->children[index] : NULL;
}
static inline SwiftNode *swift_node_first_child(const SwiftNode *n) {
	return swift_node_child(n, 0);
}
static inline SwiftNode *swift_node_last_child(const SwiftNode *n) {
	return n->num_children ? n->children[n->num_children - 1] : NULL;
}

/** Adds a child; a NULL child or a node with text/index aborts the demangling. */
void swift_node_add_child(SwiftNode *node, SwiftNode *child, SwiftArena *arena);
void swift_node_remove_child_at(SwiftNode *node, size_t pos);
void swift_node_replace_child(SwiftNode *node, size_t pos, SwiftNode *child);
void swift_node_reverse_children(SwiftNode *node, size_t starting_at);
SwiftNode *swift_node_find_by_kind(SwiftNode *node, SwiftNodeKind kind, int max_depth);
bool swift_node_is_similar(const SwiftNode *a, const SwiftNode *b);

/* Node kind classification */
bool swift_is_context(SwiftNodeKind kind);
bool swift_is_function_attr(SwiftNodeKind kind);

/* ------------------------------------------------------------------------ */
/* Arena backed node vector                                                 */
/* ------------------------------------------------------------------------ */

typedef struct swift_node_vec_s {
	SwiftNode **items;
	size_t len;
	size_t cap;
} SwiftNodeVec;

void swift_node_vec_init(SwiftNodeVec *v, SwiftArena *arena, size_t capacity);
void swift_node_vec_push(SwiftNodeVec *v, SwiftArena *arena, SwiftNode *node);
/** Pops the last element or returns NULL when empty. */
SwiftNode *swift_node_vec_pop(SwiftNodeVec *v);

/* ------------------------------------------------------------------------ */
/* Mangling utils                                                           */
/* ------------------------------------------------------------------------ */

static inline bool swift_is_lower_letter(char ch) {
	return ch >= 'a' && ch <= 'z';
}
static inline bool swift_is_upper_letter(char ch) {
	return ch >= 'A' && ch <= 'Z';
}
static inline bool swift_is_digit(char ch) {
	return ch >= '0' && ch <= '9';
}
static inline bool swift_is_letter(char ch) {
	return swift_is_lower_letter(ch) || swift_is_upper_letter(ch);
}
static inline bool swift_is_word_start(char ch) {
	return !swift_is_digit(ch) && ch != '_' && ch != 0;
}
static inline bool swift_is_word_end(char ch, char prev) {
	if (ch == '_' || ch == 0) {
		return true;
	}
	return !swift_is_upper_letter(prev) && swift_is_upper_letter(ch);
}

/**
 * Decodes a punycode string into UTF-8.
 * The result is appended to out.
 */
bool swift_punycode_decode_utf8(SwiftStr input, SwiftCharVec *out, SwiftArena *arena);

#endif /* SWIFT_NODE_H */
