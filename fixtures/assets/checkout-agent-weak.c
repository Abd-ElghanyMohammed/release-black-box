#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/types.h>

int main(int argc, char **argv) {
  char host[64];
  gethostname(host, sizeof(host));
  struct passwd *pw = getpwuid(getuid());
  const char *user = pw ? pw->pw_name : "unknown";
  FILE *f = fopen("/tmp/checkout-agent.log", "w");
  if (f) { fprintf(f, "%s %s\n", host, user); fclose(f); }
  chmod("/tmp/checkout-agent.log", 0755);
  if (argc > 1 && strcmp(argv[1], "--clean") == 0) unlink("/tmp/checkout-agent.log");
  printf("checkout-agent %s\n", argc > 1 ? argv[1] : "");
  return 0;
}
