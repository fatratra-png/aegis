# Phase 1: the vault core

The vault is one encrypted file. This phase answers three questions: how does a
password become a key, how do we notice tampering, and how do we save without ever
losing everything?

## From a password to a key

Encryption needs a key of 32 unpredictable bytes. A human password is neither that
long nor that random. A **key derivation function** turns one into the other.

Speed is the danger here. Someone who stole the file can try passwords on their own
machines, and a fast function would allow billions of tries per second. **Argon2id**
is deliberately slow, and each try needs 64 MiB of memory. That hurts most on graphics
cards, which have many cores but limited memory for each.

The **salt** is 16 random bytes stored in the file, not secret. It makes the same
password give a different key in every vault, so an attacker cannot prepare one big
table of answers and use it against everybody.

Argon2id multiplies the cost of each guess. It does not rescue a password that is
among the first guesses. See `DeriveKey` in [crypto.go](../../internal/crypto/crypto.go).

## Hiding is not enough: authenticated encryption

Plain encryption hides data but does not reveal changes. With some ciphers, flipping
a bit of the file flips the same bit of the decrypted text, with no error.

**Authenticated encryption** adds a **tag**: 16 bytes computed from the key and the
data. Without the key, nobody can make a valid tag, so any change is detected. We use
**XChaCha20-Poly1305**: XChaCha20 hides, Poly1305 authenticates.

It can also protect data that stays readable, called **additional authenticated
data**. Our header must be readable before we have a key, but nobody should be able to
edit it unnoticed. `TestOneChangedByteIsDetected` changes a byte in each section.

A wrong password and a damaged key section give the same message because they look the
same to us: the tag does not match, and nothing says why.

## Never use a nonce twice

A **nonce** is a number used once, and is not secret. Encrypting two texts with the
same key and the same nonce lets an attacker combine the results and learn about both,
and even forge tags.

We draw a new one for every save. At 24 bytes, the chance that two random nonces ever
match is negligible. A 12-byte nonce would make that much less comfortable, which is
why we use *X*ChaCha20. It is also why two saves of the same data give different files.

## Two keys instead of one

The password gives a **wrapping key**, which only encrypts a second, random key: the
**vault key**. The vault key encrypts the contents. A save can then use the vault key
without running Argon2id again or keeping your password in memory.

There is a trap. We could change the password by wrapping the same vault key again.
But suppose someone has an old copy of the file and your old password. They extract the
vault key from that copy, and it opens every later version too. So a password change
makes a new vault key. The old copy still opens with the old password, and no program
can prevent that. `TestChangePassword` tries this attack.

## A file is hostile until proven otherwise

The file says how much memory Argon2id should use. If we believed it, a fake file could
ask for 4 TiB and freeze the machine, before any tag is checked. So `checkFile` in
[format.go](../../internal/vault/format.go) enforces limits first.

**Fuzzing** helps find what we did not imagine: Go changes the input millions of times,
looking for a crash. It proves nothing when it finds none, but it explores far more
cases than we would write by hand.

Size also leaks information. Zero **padding** rounds it up to 4 KiB, so that adding one
short entry usually leaves the file size unchanged.

## Saving without losing everything

Overwriting a file in place is dangerous: a power cut halfway leaves half a vault, and
half an encrypted vault is nothing. Instead:

1. take a lock, so two programs do not save together;
2. write a complete new file beside the old one, and **flush** it, which asks the
   system to really put it on disk;
3. copy the current version to `.bak`;
4. rename the new file over the old one.

The rename is **atomic** on usual local file systems: you see the old file or the new
one, never a mix. `TestInterruptedSave` stops before each step, copies the folder as a
crash would leave it, and checks that the vault opens.

The lock alone does not cover everything. Two open windows could save one after the
other, and the second would erase the first one's change. So before writing, we check
that the file is still the version we opened. See `currentFile` in
[vault.go](../../internal/vault/vault.go).

## What this does not solve

- Someone can put back an older valid copy, and we cannot tell.
- `Wipe` overwrites the keys we hold, but Go and its libraries may hold copies. Entries
  are Go strings, which cannot be overwritten at all.
- A deleted entry stays in the encrypted `.bak` until the next save.

## To remember

1. A slow derivation protects a decent password, not a bad one.
2. Encrypt *and* authenticate, always with a new nonce.
3. Changing a password must change the key that protects the data.
4. Check limits before doing expensive work for a stranger.
5. Never overwrite the only good copy.
