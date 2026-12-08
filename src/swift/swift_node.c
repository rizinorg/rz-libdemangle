// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#include "swift_node.h"
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------------ */
/* String slice                                                             */
/* ------------------------------------------------------------------------ */

SwiftStr swift_str(const char *cstr) {
	SwiftStr s;
	s.ptr = cstr ? cstr : "";
	s.len = cstr ? strlen(cstr) : 0;
	return s;
}

SwiftStr swift_str_n(const char *ptr, size_t len) {
	SwiftStr s;
	s.ptr = ptr ? ptr : "";
	s.len = ptr ? len : 0;
	return s;
}

bool swift_str_eq(SwiftStr a, SwiftStr b) {
	return a.len == b.len && (a.len == 0 || !memcmp(a.ptr, b.ptr, a.len));
}

bool swift_str_eq_c(SwiftStr a, const char *cstr) {
	return swift_str_eq(a, swift_str(cstr));
}

bool swift_str_starts_with(SwiftStr s, const char *prefix) {
	size_t len = strlen(prefix);
	return s.len >= len && !memcmp(s.ptr, prefix, len);
}

bool swift_str_ends_with(SwiftStr s, const char *suffix) {
	size_t len = strlen(suffix);
	return s.len >= len && !memcmp(s.ptr + s.len - len, suffix, len);
}

SwiftStr swift_str_substr(SwiftStr s, size_t start, size_t len) {
	if (start > s.len) {
		start = s.len;
	}
	if (len > s.len - start) {
		len = s.len - start;
	}
	return swift_str_n(s.ptr + start, len);
}

SwiftStr swift_str_drop_front(SwiftStr s, size_t n) {
	return swift_str_substr(s, n, SIZE_MAX);
}

SwiftStr swift_str_drop_back(SwiftStr s, size_t n) {
	return swift_str_substr(s, 0, n > s.len ? 0 : s.len - n);
}

size_t swift_str_find_char(SwiftStr s, char c) {
	for (size_t i = 0; i < s.len; i++) {
		if (s.ptr[i] == c) {
			return i;
		}
	}
	return SIZE_MAX;
}

size_t swift_str_find(SwiftStr s, const char *needle) {
	size_t nlen = strlen(needle);
	if (nlen > s.len) {
		return SIZE_MAX;
	}
	for (size_t i = 0; i + nlen <= s.len; i++) {
		if (!memcmp(s.ptr + i, needle, nlen)) {
			return i;
		}
	}
	return SIZE_MAX;
}

/* ------------------------------------------------------------------------ */
/* Arena allocator                                                          */
/* ------------------------------------------------------------------------ */

struct swift_arena_slab_s {
	SwiftArenaSlab *previous;
	/* followed by the slab memory */
};

#define ARENA_ALIGN    16
#define ARENA_SLAB_HDR ((sizeof(SwiftArenaSlab) + ARENA_ALIGN - 1) & ~(size_t)(ARENA_ALIGN - 1))

void swift_arena_init(SwiftArena *arena) {
	memset(arena, 0, sizeof(*arena));
	arena->slab_size = 100 * sizeof(SwiftNode);
}

void swift_arena_fini(SwiftArena *arena) {
	SwiftArenaSlab *slab = arena->slab;
	while (slab) {
		SwiftArenaSlab *prev = slab->previous;
		free(slab);
		slab = prev;
	}
	arena->slab = NULL;
	arena->cur = NULL;
	arena->end = NULL;
}

static char *arena_align(char *ptr) {
	return (char *)(((uintptr_t)ptr + ARENA_ALIGN - 1) & ~(uintptr_t)(ARENA_ALIGN - 1));
}

void *swift_arena_alloc(SwiftArena *arena, size_t size) {
	char *ptr = arena->cur ? arena_align(arena->cur) : NULL;
	if (!size) {
		size = 1;
	}
	if (!ptr || ptr > arena->end || (size_t)(arena->end - ptr) < size) {
		/* slab sizes are doubled for each new slab */
		size_t slab_size = arena->slab_size * 2;
		if (slab_size < size + ARENA_ALIGN) {
			slab_size = size + ARENA_ALIGN;
		}
		SwiftArenaSlab *slab = malloc(ARENA_SLAB_HDR + slab_size);
		if (!slab) {
			swift_arena_fail(arena);
			return NULL;
		}
		arena->slab_size = slab_size;
		slab->previous = arena->slab;
		arena->slab = slab;
		ptr = (char *)slab + ARENA_SLAB_HDR;
		arena->end = ptr + slab_size;
	}
	arena->cur = ptr + size;
	return ptr;
}

void *swift_arena_grow(SwiftArena *arena, void *ptr, size_t elem_size, size_t *capacity, size_t used, size_t min_growth) {
	size_t old_size = *capacity * elem_size;
	size_t add_size = min_growth * elem_size;
	if (ptr && (char *)ptr + old_size == arena->cur && (size_t)(arena->end - arena->cur) >= add_size) {
		/* the array is at the end of the slab and there is enough space */
		arena->cur += add_size;
		*capacity += min_growth;
		return ptr;
	}
	size_t growth = min_growth >= 4 ? min_growth : 4;
	if (growth < *capacity * 2) {
		growth = *capacity * 2;
	}
	void *mem = swift_arena_alloc(arena, (*capacity + growth) * elem_size);
	if (!mem) {
		return NULL;
	}
	if (ptr && used) {
		memcpy(mem, ptr, used * elem_size);
	}
	*capacity += growth;
	return mem;
}

char *swift_arena_strndup(SwiftArena *arena, const char *str, size_t len) {
	char *copy = swift_arena_alloc(arena, len + 1);
	if (!copy) {
		return NULL;
	}
	if (len) {
		memcpy(copy, str, len);
	}
	copy[len] = 0;
	return copy;
}

/* ------------------------------------------------------------------------ */
/* Arena backed char vector                                                 */
/* ------------------------------------------------------------------------ */

void swift_char_vec_init(SwiftCharVec *v, SwiftArena *arena, size_t capacity) {
	v->len = 0;
	v->cap = capacity;
	v->data = capacity ? swift_arena_alloc(arena, capacity) : NULL;
	if (!v->data) {
		v->cap = 0;
	}
}

static bool char_vec_reserve(SwiftCharVec *v, SwiftArena *arena, size_t extra) {
	if (v->len + extra <= v->cap) {
		return true;
	}
	char *data = swift_arena_grow(arena, v->data, 1, &v->cap, v->len, extra);
	if (!data) {
		return false;
	}
	v->data = data;
	return true;
}

void swift_char_vec_push(SwiftCharVec *v, SwiftArena *arena, char c) {
	if (!char_vec_reserve(v, arena, 1)) {
		return;
	}
	v->data[v->len++] = c;
}

void swift_char_vec_append(SwiftCharVec *v, SwiftArena *arena, SwiftStr str) {
	if (!str.len || !char_vec_reserve(v, arena, str.len)) {
		return;
	}
	memcpy(v->data + v->len, str.ptr, str.len);
	v->len += str.len;
}

void swift_char_vec_append_c(SwiftCharVec *v, SwiftArena *arena, const char *str) {
	swift_char_vec_append(v, arena, swift_str(str));
}

void swift_char_vec_append_int(SwiftCharVec *v, SwiftArena *arena, int64_t number) {
	char buf[32];
	snprintf(buf, sizeof(buf), "%lld", (long long)number);
	swift_char_vec_append_c(v, arena, buf);
}

void swift_char_vec_append_uint(SwiftCharVec *v, SwiftArena *arena, uint64_t number) {
	char buf[32];
	snprintf(buf, sizeof(buf), "%llu", (unsigned long long)number);
	swift_char_vec_append_c(v, arena, buf);
}

SwiftStr swift_char_vec_str(const SwiftCharVec *v) {
	return swift_str_n(v->data, v->len);
}

/* ------------------------------------------------------------------------ */
/* Heap string builder                                                      */
/* ------------------------------------------------------------------------ */

void swift_strbuf_init(SwiftStrBuf *sb) {
	memset(sb, 0, sizeof(*sb));
}

void swift_strbuf_fini(SwiftStrBuf *sb) {
	free(sb->data);
	memset(sb, 0, sizeof(*sb));
}

static bool strbuf_reserve(SwiftStrBuf *sb, size_t extra) {
	if (sb->oom) {
		return false;
	}
	if (sb->len + extra + 1 <= sb->cap) {
		return true;
	}
	size_t cap = sb->cap ? sb->cap : 64;
	while (cap < sb->len + extra + 1) {
		cap *= 2;
	}
	char *data = realloc(sb->data, cap);
	if (!data) {
		sb->oom = true;
		return false;
	}
	sb->data = data;
	sb->cap = cap;
	return true;
}

void swift_strbuf_append_n(SwiftStrBuf *sb, const char *str, size_t len) {
	if (!strbuf_reserve(sb, len)) {
		return;
	}
	if (len) {
		memcpy(sb->data + sb->len, str, len);
	}
	sb->len += len;
	sb->data[sb->len] = 0;
}

void swift_strbuf_append(SwiftStrBuf *sb, const char *str) {
	swift_strbuf_append_n(sb, str, strlen(str));
}

void swift_strbuf_append_str(SwiftStrBuf *sb, SwiftStr str) {
	swift_strbuf_append_n(sb, str.ptr, str.len);
}

void swift_strbuf_append_char(SwiftStrBuf *sb, char c) {
	swift_strbuf_append_n(sb, &c, 1);
}

void swift_strbuf_append_uint(SwiftStrBuf *sb, uint64_t n) {
	char buf[32];
	snprintf(buf, sizeof(buf), "%llu", (unsigned long long)n);
	swift_strbuf_append(sb, buf);
}

void swift_strbuf_append_int(SwiftStrBuf *sb, int64_t n) {
	char buf[32];
	snprintf(buf, sizeof(buf), "%lld", (long long)n);
	swift_strbuf_append(sb, buf);
}

void swift_strbuf_append_hex(SwiftStrBuf *sb, uint64_t n) {
	char buf[32];
	snprintf(buf, sizeof(buf), "%llX", (unsigned long long)n);
	swift_strbuf_append(sb, buf);
}

void swift_strbuf_truncate(SwiftStrBuf *sb, size_t len) {
	if (len < sb->len) {
		sb->len = len;
		sb->data[len] = 0;
	}
}

SwiftStr swift_strbuf_str(const SwiftStrBuf *sb) {
	return swift_str_n(sb->data, sb->len);
}

char *swift_strbuf_detach(SwiftStrBuf *sb) {
	char *data;
	if (sb->oom) {
		swift_strbuf_fini(sb);
		return NULL;
	}
	data = sb->data;
	if (!data) {
		data = calloc(1, 1);
	}
	memset(sb, 0, sizeof(*sb));
	return data;
}

/* ------------------------------------------------------------------------ */
/* Nodes                                                                    */
/* ------------------------------------------------------------------------ */

SwiftNode *swift_node_new(SwiftArena *arena, SwiftNodeKind kind) {
	SwiftNode *node = swift_arena_alloc(arena, sizeof(SwiftNode));
	if (!node) {
		return NULL;
	}
	memset(node, 0, sizeof(*node));
	node->kind = kind;
	node->payload = SWIFT_PAYLOAD_NONE;
	return node;
}

SwiftNode *swift_node_new_index(SwiftArena *arena, SwiftNodeKind kind, uint64_t index) {
	SwiftNode *node = swift_node_new(arena, kind);
	if (!node) {
		return NULL;
	}
	node->payload = SWIFT_PAYLOAD_INDEX;
	node->index = index;
	return node;
}

SwiftNode *swift_node_new_text(SwiftArena *arena, SwiftNodeKind kind, SwiftStr text) {
	SwiftNode *node = swift_node_new(arena, kind);
	if (!node) {
		return NULL;
	}
	char *copy = swift_arena_strndup(arena, text.ptr, text.len);
	if (!copy) {
		return NULL;
	}
	node->payload = SWIFT_PAYLOAD_TEXT;
	node->text = swift_str_n(copy, text.len);
	return node;
}

SwiftNode *swift_node_new_cstr(SwiftArena *arena, SwiftNodeKind kind, const char *text) {
	return swift_node_new_text(arena, kind, swift_str(text));
}

void swift_node_add_child(SwiftNode *node, SwiftNode *child, SwiftArena *arena) {
	if (!node || !child || node->payload != SWIFT_PAYLOAD_NONE) {
		/* cannot add child */
		swift_arena_fail(arena);
		return;
	}
	if (node->num_children >= node->cap_children) {
		size_t growth = node->cap_children < 2 ? 2 - node->cap_children : 1;
		SwiftNode **children = swift_arena_grow(arena, node->children, sizeof(SwiftNode *),
			&node->cap_children, node->num_children, growth);
		if (!children) {
			return;
		}
		node->children = children;
	}
	node->children[node->num_children++] = child;
}

void swift_node_remove_child_at(SwiftNode *node, size_t pos) {
	if (pos >= node->num_children) {
		return;
	}
	for (size_t i = pos; i + 1 < node->num_children; i++) {
		node->children[i] = node->children[i + 1];
	}
	node->num_children--;
}

void swift_node_replace_child(SwiftNode *node, size_t pos, SwiftNode *child) {
	if (pos < node->num_children) {
		node->children[pos] = child;
	}
}

void swift_node_reverse_children(SwiftNode *node, size_t starting_at) {
	if (starting_at >= node->num_children) {
		return;
	}
	for (size_t i = starting_at, j = node->num_children - 1; i < j; i++, j--) {
		SwiftNode *tmp = node->children[i];
		node->children[i] = node->children[j];
		node->children[j] = tmp;
	}
}

SwiftNode *swift_node_find_by_kind(SwiftNode *node, SwiftNodeKind kind, int max_depth) {
	if (node->kind == kind) {
		return node;
	}
	if (max_depth <= 0) {
		return NULL;
	}
	for (size_t i = 0; i < node->num_children; i++) {
		SwiftNode *match = swift_node_find_by_kind(node->children[i], kind, max_depth - 1);
		if (match) {
			return match;
		}
	}
	return NULL;
}

bool swift_node_is_similar(const SwiftNode *a, const SwiftNode *b) {
	if (a->kind != b->kind || a->payload != b->payload) {
		return false;
	}
	switch (a->payload) {
	case SWIFT_PAYLOAD_INDEX:
		return a->index == b->index;
	case SWIFT_PAYLOAD_TEXT:
		return swift_str_eq(a->text, b->text);
	default:
		return a->num_children == b->num_children;
	}
}

bool swift_is_context(SwiftNodeKind kind) {
	switch (kind) {
	case NK_Allocator:
	case NK_AnonymousContext:
	case NK_Class:
	case NK_Constructor:
	case NK_Deallocator:
	case NK_DefaultArgumentInitializer:
	case NK_Destructor:
	case NK_DidSet:
	case NK_Enum:
	case NK_ExplicitClosure:
	case NK_Extension:
	case NK_Function:
	case NK_Getter:
	case NK_GlobalGetter:
	case NK_IVarInitializer:
	case NK_IVarDestroyer:
	case NK_ImplicitClosure:
	case NK_Initializer:
	case NK_InitAccessor:
	case NK_IsolatedDeallocator:
	case NK_MaterializeForSet:
	case NK_ModifyAccessor:
	case NK_Modify2Accessor:
	case NK_Module:
	case NK_NativeOwningAddressor:
	case NK_NativeOwningMutableAddressor:
	case NK_NativePinningAddressor:
	case NK_NativePinningMutableAddressor:
	case NK_OtherNominalType:
	case NK_OwningAddressor:
	case NK_OwningMutableAddressor:
	case NK_PropertyWrapperBackingInitializer:
	case NK_PropertyWrapperInitFromProjectedValue:
	case NK_Protocol:
	case NK_ProtocolSymbolicReference:
	case NK_ReadAccessor:
	case NK_Read2Accessor:
	case NK_Setter:
	case NK_Static:
	case NK_Structure:
	case NK_Subscript:
	case NK_TypeSymbolicReference:
	case NK_TypeAlias:
	case NK_UnsafeAddressor:
	case NK_UnsafeMutableAddressor:
	case NK_Variable:
	case NK_WillSet:
	case NK_OpaqueReturnTypeOf:
	case NK_AutoDiffFunction:
	case NK_BuiltinTupleType:
		return true;
	default:
		return false;
	}
}

bool swift_is_function_attr(SwiftNodeKind kind) {
	switch (kind) {
	case NK_FunctionSignatureSpecialization:
	case NK_GenericSpecialization:
	case NK_GenericSpecializationPrespecialized:
	case NK_InlinedGenericFunction:
	case NK_GenericSpecializationNotReAbstracted:
	case NK_GenericPartialSpecialization:
	case NK_GenericPartialSpecializationNotReAbstracted:
	case NK_GenericSpecializationInResilienceDomain:
	case NK_ObjCAttribute:
	case NK_NonObjCAttribute:
	case NK_DynamicAttribute:
	case NK_DirectMethodReferenceAttribute:
	case NK_VTableAttribute:
	case NK_PartialApplyForwarder:
	case NK_PartialApplyObjCForwarder:
	case NK_OutlinedVariable:
	case NK_OutlinedReadOnlyObject:
	case NK_OutlinedBridgedMethod:
	case NK_MergedFunction:
	case NK_DistributedThunk:
	case NK_DistributedAccessor:
	case NK_DynamicallyReplaceableFunctionImpl:
	case NK_DynamicallyReplaceableFunctionKey:
	case NK_DynamicallyReplaceableFunctionVar:
	case NK_AsyncFunctionPointer:
	case NK_AsyncAwaitResumePartialFunction:
	case NK_AsyncSuspendResumePartialFunction:
	case NK_AccessibleFunctionRecord:
	case NK_BackDeploymentThunk:
	case NK_BackDeploymentFallback:
	case NK_HasSymbolQuery:
	case NK_CoroFunctionPointer:
	case NK_DefaultOverride:
		return true;
	default:
		return false;
	}
}

/* ------------------------------------------------------------------------ */
/* Arena backed node vector                                                 */
/* ------------------------------------------------------------------------ */

void swift_node_vec_init(SwiftNodeVec *v, SwiftArena *arena, size_t capacity) {
	v->len = 0;
	v->cap = capacity;
	v->items = capacity ? swift_arena_alloc(arena, capacity * sizeof(SwiftNode *)) : NULL;
	if (!v->items) {
		v->cap = 0;
	}
}

void swift_node_vec_push(SwiftNodeVec *v, SwiftArena *arena, SwiftNode *node) {
	if (v->len >= v->cap) {
		SwiftNode **items = swift_arena_grow(arena, v->items, sizeof(SwiftNode *), &v->cap, v->len, 1);
		if (!items) {
			return;
		}
		v->items = items;
	}
	v->items[v->len++] = node;
}

SwiftNode *swift_node_vec_pop(SwiftNodeVec *v) {
	if (!v->len) {
		return NULL;
	}
	return v->items[--v->len];
}
