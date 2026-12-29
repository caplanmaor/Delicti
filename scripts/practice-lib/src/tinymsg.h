#ifndef TINYMSG_H
#define TINYMSG_H
#include <stddef.h>
#include <stdint.h>

typedef struct { char *name; char *note; int records; } tinymsg;

/* A message is "TM", then records: one type byte, one length byte, then that many bytes. */
tinymsg *tinymsg_parse(const uint8_t *data, size_t size);
void tinymsg_free(tinymsg *m);
#endif
