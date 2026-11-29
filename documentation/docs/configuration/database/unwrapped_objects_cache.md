# The Unwrapped Objects Cache

!!! info "Detailed reference"
    For the full technical reference on the KMS in-memory caches — architecture, public API, configuration options, and security trade-offs — see [Object Cache and Unwrapped Cache](../object-cache.md).

The unwrapped cache is a memory cache, and it is not persistent. The unwrapped cache is used to store unwrapped objects
that are fetched from the database.

When a wrapped object is fetched from the database, it is unwrapped and stored in the unwrapped cache.
Further calls to the same object will use the unwrapped object from the cache until the cache expires.

The time in minutes after which an unused object is evicted from the cache is configurable
using the `unwrapped_cache_max_age` setting. The default is 15 minutes.

When HSM keys wrap objects, a long expiration time will reduce the number of calls made to HSM to unwrap the object.
However, increasing the cache time will increase the memory used by the KMS server and expose the key in clear text
in the memory for a longer time.

![Unwrapped objects cache: unwrapped once, then reused from memory](diagrams/unwrapped_objects_cache_overview.svg)

## See also

- [Databases overview](./configuration.md)
- [Object Cache and Unwrapped Cache](../object-cache.md)
