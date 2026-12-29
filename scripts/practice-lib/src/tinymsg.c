#include "tinymsg.h"
#include <stdlib.h>
#include <string.h>

#define NAME_MAX_LEN 16
#define NOTE_MAX_LEN 64

static int read_name(tinymsg *m, const uint8_t *p, size_t len) {
  if (!m->name && !(m->name = calloc(1, NAME_MAX_LEN))) return -1;
  /* Planted: len is never compared with NAME_MAX_LEN. */
  for (size_t i = 0; i < len; i++) m->name[i] = (char)p[i];
  return 0;
}

static int read_note(tinymsg *m, const uint8_t *p, size_t len) {
  if (len >= NOTE_MAX_LEN) return -1;
  if (!m->note && !(m->note = calloc(1, NOTE_MAX_LEN))) return -1;
  memcpy(m->note, p, len);
  m->note[len] = 0;
  return 0;
}

tinymsg *tinymsg_parse(const uint8_t *data, size_t size) {
  if (size < 2 || data[0] != 'T' || data[1] != 'M') return NULL;
  tinymsg *m = calloc(1, sizeof *m);
  if (!m) return NULL;
  size_t at = 2;
  while (size - at >= 2) {
    uint8_t type = data[at], len = data[at + 1];
    at += 2;
    if (len > size - at) break;
    if (type == 1 ? read_name(m, data + at, len) : type == 2 ? read_note(m, data + at, len) : 0) break;
    m->records++;
    at += len;
  }
  return m;
}

void tinymsg_free(tinymsg *m) {
  if (!m) return;
  free(m->name);
  free(m->note);
  free(m);
}
