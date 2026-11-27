## 3.1.2

- Fixed decryption leaving the source file open when it fails, e.g. with a wrong password
- Fixed `AesCryptOwMode.rename` hanging forever on a file name without a dot, and renaming the folder instead of the file when a folder name has one
- Fixed empty data, text and files failing to decrypt
- Fixed `decryptTextFromFile` reading past the end of very short data; invalid text now throws a `FormatException`
- Fixed `sha256()` and `hmacSha256()` hashing the wrong bytes for a `Uint8List` view, and refusing empty data
- Documented that the asynchronous methods still encrypt on the calling isolate, with an `Isolate.run` example for large files
- Small cleanups from [#5](https://github.com/CodingFries/aes_crypt_null_safe/pull/5) and [#6](https://github.com/CodingFries/aes_crypt_null_safe/pull/6) by [@jarrodcolburn](https://github.com/jarrodcolburn), thank you
- Fixed the test that decrypts a file made by AES Crypt, and added regression tests
- Pointed the example links at this repo and added an issue tracker and topics to the pubspec

## 3.1.1

- Updated flutter_lints to version 6.0.0
- Replaced print statements with developer.log for improved logging
- Standardized variable naming in tests for consistency
- Fixed outdated phpseclib link to use HTTPS in README
- Standardized naming conventions and improved formatting in cryptor.dart
- Minor grammar corrections in README

## 3.1.0

- Refactored code for better formatting consistency and readability
- Improved method naming and documentation
- Enhanced README with clearer package details
- Updated Dart SDK, dependencies, and linter configuration
- Improved string interpolation and formatting in example files

## 3.0.0

- Updated dependencies
- Fix warnings

## 2.0.2

- Fixed this issue
  https://github.com/CodingFries/aes_crypt_null_safe/issues/1

## 2.0.1

- Updated Readme

## 2.0.0

- Added Null Safety
