# wl-fuzzer - coverage-guided Wayland protocol fuzzer and DSL

wl-fuzzer finds request sequences that crash, hang, or trip sanitizers in a Wayland
compositor or its libraries. A test case is a *program*: a short text file that
connects clients, binds globals, creates objects, sends requests, and reacts to
events. The client interpreter (`wlfz-client`) runs a program; the fuzzer
generates and mutates programs, keeps the ones that reach new code, and
buckets the ones that crash.

Nothing outside `targets/` knows a particular compositor. A *target* tells the
fuzzer how to boot one, how to recognize its own frames in a crash, and how
to act on it out of band (`ctl`). `targets/sway` is the one target so far;
any compositor can also be run with no target package, through
`--compositor CMD`.
