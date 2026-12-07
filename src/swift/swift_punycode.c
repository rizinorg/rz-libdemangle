// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#include "swift_node.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define PC_BASE         36
#define PC_TMIN         1
#define PC_TMAX         26
#define PC_SKEW         38
#define PC_DAMP         700
#define PC_INITIAL_BIAS 72
#define PC_INITIAL_N    128u
#define PC_DELIMITER    '_'

static int digit_index(char value) {
	if (value >= 'a' && value <= 'z') {
		return value - 'a';
	}
	if (value >= 'A' && value <= 'J') {
		return value - 'A' + 26;
	}
	return -1;
}

static bool is_valid_unicode_scalar(uint32_t s) {
	// Also accept the range of 0xD800 - 0xD880, which is used for non-symbol
	// ASCII characters.
	return (s < 0xD880) || (s >= 0xE000 && s <= 0x10FFFF);
}

static int adapt(int delta, int numpoints, bool firsttime) {
	if (firsttime) {
		delta = delta / PC_DAMP;
	} else {
		delta = delta / 2;
	}
	delta += delta / numpoints;
	int k = 0;
	while (delta > ((PC_BASE - PC_TMIN) * PC_TMAX) / 2) {
		delta /= PC_BASE - PC_TMIN;
		k += PC_BASE;
	}
	return k + (((PC_BASE - PC_TMIN + 1) * delta) / (delta + PC_SKEW));
}

typedef struct code_points_s {
	uint32_t *data;
	size_t len;
	size_t cap;
} CodePoints;

static bool cp_insert(CodePoints *cp, size_t at, uint32_t value) {
	if (cp->len >= cp->cap) {
		size_t cap = cp->cap ? cp->cap * 2 : 16;
		uint32_t *data = realloc(cp->data, cap * sizeof(uint32_t));
		if (!data) {
			return false;
		}
		cp->data = data;
		cp->cap = cap;
	}
	if (at > cp->len) {
		at = cp->len;
	}
	memmove(cp->data + at + 1, cp->data + at, (cp->len - at) * sizeof(uint32_t));
	cp->data[at] = value;
	cp->len++;
	return true;
}

static bool decode_punycode(SwiftStr input, CodePoints *out) {
	uint32_t n = PC_INITIAL_N;
	int i = 0;
	int bias = PC_INITIAL_BIAS;
	size_t last_delimiter = SIZE_MAX;

	for (size_t k = 0; k < input.len; k++) {
		if (input.ptr[k] == PC_DELIMITER) {
			last_delimiter = k;
		}
	}
	if (last_delimiter != SIZE_MAX) {
		for (size_t k = 0; k < last_delimiter; k++) {
			unsigned char c = (unsigned char)input.ptr[k];
			// The encoded string must not contain non ASCII characters.
			if (c > 0x7f) {
				return false;
			}
			if (!cp_insert(out, out->len, c)) {
				return false;
			}
		}
		input = swift_str_drop_front(input, last_delimiter + 1);
	}

	while (input.len) {
		int oldi = i;
		int w = 1;
		for (int kk = PC_BASE;; kk += PC_BASE) {
			if (!input.len) {
				return false;
			}
			char code_point = input.ptr[0];
			input = swift_str_drop_front(input, 1);
			int digit = digit_index(code_point);
			if (digit < 0) {
				return false;
			}
			// Make sure that the multiplication result cannot overflow.
			if (digit > (INT_MAX - i) / w) {
				return false;
			}
			i = i + digit * w;
			int t = kk <= bias ? PC_TMIN : kk >= bias + PC_TMAX ? PC_TMAX
									    : kk - bias;
			if (digit < t) {
				break;
			}
			// Make sure that the multiplication result cannot overflow.
			if (w > INT_MAX / (PC_BASE - t)) {
				return false;
			}
			w = w * (PC_BASE - t);
		}
		size_t npoints = out->len + 1;
		bias = adapt(i - oldi, (int)npoints, oldi == 0);
		// Make sure that the addition result cannot overflow.
		if ((size_t)i / npoints > (size_t)INT_MAX - n) {
			return false;
		}
		n = n + (uint32_t)((size_t)i / npoints);
		i = (int)((size_t)i % npoints);
		// Use the custom range for non-symbol ASCII characters.
		if (n < 0x80) {
			return false;
		}
		if (!cp_insert(out, (size_t)i, n)) {
			return false;
		}
		++i;
	}
	return true;
}

static bool encode_to_utf8(const CodePoints *cp, SwiftCharVec *out, SwiftArena *arena) {
	for (size_t k = 0; k < cp->len; k++) {
		uint32_t s = cp->data[k];
		if (!is_valid_unicode_scalar(s)) {
			return false;
		}
		if (s >= 0xD800 && s < 0xD880) {
			s -= 0xD800;
		}
		if (s < 0x80) {
			swift_char_vec_push(out, arena, (char)s);
		} else if (s < 0x800) {
			swift_char_vec_push(out, arena, (char)(0xC0 | (s >> 6)));
			swift_char_vec_push(out, arena, (char)(0x80 | (s & 0x3F)));
		} else if (s < 0x10000) {
			swift_char_vec_push(out, arena, (char)(0xE0 | (s >> 12)));
			swift_char_vec_push(out, arena, (char)(0x80 | ((s >> 6) & 0x3F)));
			swift_char_vec_push(out, arena, (char)(0x80 | (s & 0x3F)));
		} else {
			swift_char_vec_push(out, arena, (char)(0xF0 | (s >> 18)));
			swift_char_vec_push(out, arena, (char)(0x80 | ((s >> 12) & 0x3F)));
			swift_char_vec_push(out, arena, (char)(0x80 | ((s >> 6) & 0x3F)));
			swift_char_vec_push(out, arena, (char)(0x80 | (s & 0x3F)));
		}
	}
	return true;
}

bool swift_punycode_decode_utf8(SwiftStr input, SwiftCharVec *out, SwiftArena *arena) {
	CodePoints cp = { NULL, 0, 0 };
	bool ok = decode_punycode(input, &cp) && encode_to_utf8(&cp, out, arena);
	free(cp.data);
	return ok;
}
