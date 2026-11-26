# Keys

The public halves of the minisign keys that sign the device data set:

- `mirror-current.pub`: the key CI signs with. Its secret key is in the `mirror-sign` environment.
- `mirror-next.pub`: the reserve, kept offline, so the key can change without an app update.

Both are made by `scripts/make-mirror-key.sh`, which only the owner runs. No other key is trusted.
