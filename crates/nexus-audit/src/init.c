/*
 * File: crates/nexus-audit/src/init.c
 * Purpose: the first and only system program of the throwaway virtual machine that boots a patched kernel. It runs
 *          the person's test programs one after another, prints how each ended, and restarts the machine, which ends
 *          the emulator.
 * Inputs: /tests/<name> programs from the start-up image. Outputs: marker lines on the serial console.
 * Security: runs only inside the virtual machine, which has no network, no disk and no host folder (NIST SC-39). Each
 *           test gets 120 seconds, so a hang cannot hold the audit (CWE-400). No outside input reaches this program.
 * Dependencies: the C library, linked statically.
 */
#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define TEST_SECONDS 120

/* Runs one test. Prints `NEXUS-TEST <name> exit=<n>`, `signal=<n>` or `timeout`. */
static void run_test(const char *name)
{
	char path[300];
	int status = 0, waited = 0;
	pid_t pid;

	/* SECURITY: bounded copy; a longer name is refused, not cut (CWE-120). */
	if (snprintf(path, sizeof(path), "/tests/%s", name) >= (int)sizeof(path))
		return;
	pid = fork();
	if (pid < 0) {
		printf("NEXUS-TEST %s exit=126\n", name);
		return;
	}
	if (pid == 0) {
		char *const argv[] = { path, NULL };
		char *const envp[] = { "PATH=/tests", "HOME=/", NULL };

		execve(path, argv, envp);
		_exit(127);
	}
	for (;;) {
		pid_t r = waitpid(pid, &status, WNOHANG);
		struct timespec tick = { 0, 100 * 1000 * 1000 };

		if (r == pid)
			break;
		if (r < 0 || waited++ >= TEST_SECONDS * 10) {
			kill(pid, SIGKILL);
			waitpid(pid, &status, 0);
			printf("NEXUS-TEST %s timeout\n", name);
			return;
		}
		nanosleep(&tick, NULL);
	}
	if (WIFEXITED(status))
		printf("NEXUS-TEST %s exit=%d\n", name, WEXITSTATUS(status));
	else
		printf("NEXUS-TEST %s signal=%d\n", name, WTERMSIG(status));
}

int main(void)
{
	struct dirent **list = NULL;
	int n, i;

	setvbuf(stdout, NULL, _IOLBF, 0);
	/* A kernel without one of these file systems is fine: the tests that need it will say so. */
	mkdir("/proc", 0555);
	mkdir("/sys", 0555);
	mkdir("/dev", 0755);
	mkdir("/tmp", 01777);
	mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	mount("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, NULL);
	mount("debugfs", "/sys/kernel/debug", "debugfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL);
	printf("NEXUS-AUDIT-USERSPACE\n");
	n = scandir("/tests", &list, NULL, alphasort);
	for (i = 0; i < n; i++)
		if (list[i]->d_name[0] != '.')
			run_test(list[i]->d_name);
	printf("NEXUS-AUDIT-DONE\n");
	fflush(stdout);
	sync();
	/* Let delayed kernel work (freeing, reports) finish before the machine stops. */
	sleep(2);
	reboot(RB_AUTOBOOT);
	for (;;)
		pause();
}
