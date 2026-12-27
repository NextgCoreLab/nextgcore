# The write test of the state log (#3720)

`a_write_stays_flat_at_10k_subscribers_and_the_load_is_bounded_1896` read what was written from
`/proc/self/io`. That counts the whole process, so also the files of the tests that run beside it,
and on a busy machine these passed its limit of 4 MiB.

The appends run on the thread of the test. It reads `/proc/thread-self/io` now (Linux 3.17), and
asks for exactly the bytes of the records in place of the limit. An append that rewrites the log
still fails it, and so would one that writes a record twice.
