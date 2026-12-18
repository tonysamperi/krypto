## 1.3.0
* Improve performance of PBKDF2 and HMAC: the hasher state after the inner/outer padded key is now computed once and restored instead of being recomputed on every iteration (about 2x faster)
* Improve performance of SHA256 block processing
* Added `saveState` and `restoreState` to `Hasher`

## 1.2.0
* Added uuidV4Helper
* Improve performance of generateCorrelationId

## 1.1.0
* Added correlationIdHelper

## 1.0.0
* Release 🎉
