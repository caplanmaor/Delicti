/* noted: a small note server with planted mistakes, for trying Delicti on something that runs. Never use it for real. */
#include <arpa/inet.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct note { char title[16]; char *text; size_t len; };
static struct note *current;

/* Reads up to the end of the line. */
static int line(int fd, char *out, size_t max) {
  size_t n = 0; char c;
  while (n + 1 < max && read(fd, &c, 1) == 1) { if (c == '\n') { out[n] = 0; return 1; } out[n++] = c; }
  out[n] = 0;
  return 0;
}
static void say(int fd, const char *s) { if (write(fd, s, strlen(s)) < 0) return; }

/* Mistake 1: the title is copied without looking at its length. */
static void set_title(struct note *n, const char *title) { strcpy(n->title, title); }

/* Mistake 2: closing frees the note and keeps the pointer, so showing it afterwards reads freed memory. */
static void close_note(void) { free(current->text); free(current); }
static void show_note(int fd) { say(fd, current->title[0] ? "OK shown\n" : "OK empty\n"); }

/* Mistake 3: every KEEP is held for ever, and nothing counts them. */
static char *kept[100000]; static int keeps;
static void keep(size_t len) { char *p = malloc(len); if (p) kept[keeps++ % 100000] = memset(p, 'k', len); }

static void serve(int fd) {
  char buf[512]; int in = 0;
  while (line(fd, buf, sizeof buf)) {
    if (!strcmp(buf, "LOGIN guest")) { in = 1; say(fd, "OK hello\n"); }
    else if (!in) say(fd, "NO login first\n");
    else if (!strncmp(buf, "OPEN ", 5)) { if (!current) current = calloc(1, sizeof *current); set_title(current, buf + 5); say(fd, "OK open\n"); }
    else if (!strcmp(buf, "CLOSE")) { if (current) close_note(); say(fd, "OK closed\n"); }
    else if (!strcmp(buf, "SHOW")) { if (current) show_note(fd); else say(fd, "NO note\n"); }
    else if (!strncmp(buf, "KEEP ", 5)) { long n = atol(buf + 5); if (n > 0 && n <= 1000000) keep(n); say(fd, "OK kept\n"); }
    /* Mistake 4: WAIT waits for a second client, and nobody else is served meanwhile. */
    else if (!strcmp(buf, "WAIT")) for (;;) pause();
    else say(fd, "NO such command\n");
  }
}

int main(int argc, char **argv) {
  signal(SIGPIPE, SIG_IGN);
  int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(argc > 1 ? atoi(argv[1]) : 7000) };
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 8)) { perror("noted"); return 1; }
  for (;;) { int c = accept(s, 0, 0); if (c >= 0) { serve(c); close(c); } }
}
