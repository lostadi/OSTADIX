#pragma once
char *ostadix_run(const char *source, int mode);
void ostadix_free(char *result);
char *ostadix_worker_start(const char *dir, const char *ip);
void ostadix_worker_stop(void);
char *ostadix_worker_status(void);
