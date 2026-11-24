# Delegated cgroup v2 lease manager

The lease manager now verifies the opened directory's filesystem type using
Linux `statfs(2)` (cgroup2 magic `0x63677270`) and independently checks
`/proc/self/mountinfo` for a cgroup2 mountpoint containing the requested
delegated path. Mountinfo escape sequences are decoded and the most specific
matching mountpoint is selected. A path that merely contains cgroup-like
control filenames on an ordinary filesystem is rejected before controller
inspection or child creation.

Directory traversal remains descriptor-relative and rejects symlink
components. The manager requires cpu, memory and pids controllers to be
available and already enabled by the administrator; it never changes
`cgroup.subtree_control` or creates delegation. Configured limits are read
back before a lease is returned.

The API is deliberately named `attach_pre_exec_child`: the caller must create
a trusted child that is blocked from exec, attach and verify it, and only then
release its execution gate. The lease manager does not itself spawn a process
or implement that gate, so it must not be treated as a race-free launcher or
integrated as though it provided one.

Cleanup now attempts `rmdir` while descriptors remain open. If removal fails,
the lease retains its descriptors and can be retried; after successful removal,
each descriptor is closed independently and its state is updated. Non-empty
cgroups are never removed.

Regular-file fixtures can exercise parsing and fail-closed checks but cannot
prove kernel cgroup enforcement. A real integration test still requires a
Linux environment with an explicitly delegated cgroup v2 subtree. The runner
does not yet use this lease manager, and workload execution remains outside
the native isolation backend.
