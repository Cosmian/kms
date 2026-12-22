## Build

- Test vectors and test configs now live in the repository as `test_vectors/` and `test_configs/` instead of `test_data/vectors/` and `test_data/configs/`, so adding one no longer moves the `test_data` submodule pointer and no longer makes other open PRs conflict. Branches that still changed them in `test_data` port their changes with `mise run dev:migrate-test-data`, which also takes develop's `test_data` pointer.
