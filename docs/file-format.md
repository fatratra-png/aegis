# Vault file format, version 1

This describes the file precisely enough to write a compatible reader. The code is
in [format.go](../internal/vault/format.go).

All integers are unsigned and little-endian. Offsets and sizes are in bytes.

## Layout

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | Magic bytes: `AEGISVLT` in ASCII |
| 8 | 2 | Format version: 1 |
| 10 | 16 | Random vault ID |
| 26 | 4 | Argon2id memory, in KiB |
| 30 | 4 | Argon2id passes |
| 34 | 1 | Argon2id threads |
| 35 | 16 | Salt |
| 51 | 24 | Nonce for the vault key |
| 75 | 48 | Encrypted vault key: 32 bytes, then a 16-byte tag |
| 123 | 24 | Nonce for the contents |
| 147 | rest | Encrypted contents, then a 16-byte tag |

The contents are a multiple of 4096 bytes before encryption, and never empty. So the
file size is always `147 + 4096 × n + 16`, with `n` at least 1. The smallest file is
4259 bytes.

## Checks before any key derivation

Reject the file, in this order, if:

1. it is larger than 64 MiB (67,108,864 bytes);
2. it does not start with the magic bytes;
3. its version is not 1. If it is higher, say that a newer Aegis is needed;
4. its size does not match the rule above;
5. memory is outside 19,456 to 1,048,576 KiB, passes outside 2 to 20, or threads
   outside 1 to 16.

## Decryption

1. Encode the master password as UTF-8 and normalise it to Unicode NFC.
2. Derive the 32-byte **wrapping key** with Argon2id, version 0x13, using the salt
   and settings from the file, no secret and no associated data.
3. Decrypt the **vault key** with XChaCha20-Poly1305. The key is the wrapping key.
   The additional authenticated data is bytes 0 to 50, from the magic bytes through
   the salt.
4. Decrypt the **contents** with XChaCha20-Poly1305. The key is the vault key. The
   additional authenticated data is bytes 0 to 25: magic bytes, version and vault ID.

If step 3 fails, the password is wrong or the key section is damaged. These cases
cannot be told apart. If step 4 fails, the contents are damaged.

## Decrypted contents

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Length of the JSON text |
| 4 | length | JSON text, in UTF-8 |
| 4 + length | rest | Zero bytes, up to a multiple of 4096 |

Reject a length that goes past the end.

```json
{
  "entries": [
    {
      "id": "FAKEFAKEFAKEFAKEFAKEFAKEFA",
      "name": "Example",
      "username": "someone",
      "password": "not-a-real-password",
      "url": "https://example.com",
      "notes": "",
      "group": "Dev",
      "registered_on": "2024-03-12",
      "created_at": "2027-01-01T12:00:00Z",
      "updated_at": "2027-01-01T12:00:00Z",
      "password_changed_at": "2027-01-01T12:00:00Z"
    }
  ]
}
```

- `id`, `name` and the three `_at` fields are always present. The others are left out
  when empty.
- `id` is random text, unique in the vault. Do not rely on its length or alphabet.
- `registered_on` is a date, `YYYY-MM-DD`. The `_at` fields are RFC 3339 times in UTC.
- A missing `group` means "No group". Groups have no list of their own: a group exists
  while an entry uses it.
- `entries` is `null` or an empty list in an empty vault.
- Reject unknown fields. Ignoring them would delete them at the next save. A new field
  therefore needs a new format version.

## Writing

- Use a new random nonce for every encryption, including every save.
- Refuse to write a file over 64 MiB, since it could not be opened again.
- An ordinary save keeps bytes 0 to 122 and replaces the rest.
- A master password change keeps the vault ID, and makes a new salt and a new vault key.

## Files next to the vault

For a vault named `vault.aegis`:

| File | Purpose |
|---|---|
| `vault.aegis.bak` | The previous version, in the same format. After a password change, a copy of the new version |
| `vault.aegis.lock` | Empty. Locked with `flock`, or `LockFileEx` on Windows, during a save. It is never deleted |
| `vault.aegis.tmp`, `vault.aegis.bak.tmp` | Encrypted files being written. A crash can leave one; the next save removes it |
