## CI

### Benchmarks

- The nightly benchmark measures the last release package in the same job as the checkout (`bench:ab <release> --deb <release> --arms deb,head --rounds 1`, arm order alternating by day), and the compare job compares those two fresh reports instead of the release baseline published on another day. The 5 % threshold and the noise rule are unchanged.
- `bench:compare --root <dir>` compares local reports laid out like package.cosmian.com.
- `bench:ab --arms <list>` runs a subset of the `deb,debnix,base,head` arms; `bench:ab --reverse` starts round 1 with the reversed arm order.
