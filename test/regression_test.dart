import 'dart:typed_data';

import 'package:aes_crypt_null_safe/aes_crypt_null_safe.dart';
import 'package:test/test.dart';
import 'package:universal_io/io.dart';

void main() {
  late Directory tmp;

  setUp(() => tmp = Directory.systemTemp.createTempSync('aes_crypt_test_'));
  tearDown(() => tmp.deleteSync(recursive: true));

  String path(String name) => '${tmp.path}/$name';

  group('A failed decryption closes the file', () {
    // Counts how many times this process has [file] open. Other tests run
    // in the same process, so only handles to this file are counted.
    int openHandles(String file) {
      final target = File(file).resolveSymbolicLinksSync();
      var count = 0;
      for (final fd in Directory('/proc/self/fd').listSync()) {
        try {
          if (Link(fd.path).targetSync() == target) count++;
        } on FileSystemException {
          // Closed while listing.
        }
      }
      return count;
    }

    final good = AesCrypt('right password');
    final wrong = AesCrypt('wrong password')
      ..setOverwriteMode(AesCryptOwMode.on);

    final failures = <String, void Function()>{
      'wrong password': () =>
          good.encryptDataToFileSync(Uint8List(10), path('a.aes')),
      'not an AES Crypt file': () =>
          File(path('a.aes')).writeAsStringSync('just some text'),
      'unsupported version': () => File(
        path('a.aes'),
      ).writeAsBytesSync([65, 69, 83, 3, 0, ...List.filled(200, 0)]),
    };

    final decrypts = <String, Future<void> Function()>{
      'decryptDataFromFileSync': () async =>
          wrong.decryptDataFromFileSync(path('a.aes')),
      'decryptDataFromFile': () => wrong.decryptDataFromFile(path('a.aes')),
      'decryptFileSync': () async =>
          wrong.decryptFileSync(path('a.aes'), path('a.txt')),
      'decryptFile': () => wrong.decryptFile(path('a.aes'), path('a.txt')),
    };

    for (final MapEntry(key: why, value: prepare) in failures.entries) {
      for (final MapEntry(key: name, value: decrypt) in decrypts.entries) {
        test('$name, $why', () async {
          prepare();
          for (var i = 0; i < 5; i++) {
            await expectLater(decrypt(), throwsA(anything));
          }
          expect(openHandles(path('a.aes')), 0);
        });
      }
    }
  }, skip: Platform.isLinux ? null : 'reads open files from /proc');

  group('Rename mode', () {
    final crypt = AesCrypt('password')..setOverwriteMode(AesCryptOwMode.rename);

    test('adds (1) before the extension', () {
      File(path('notes.txt')).createSync();
      expect(
        crypt.encryptDataToFileSync(Uint8List(1), path('notes.txt')),
        path('notes(1).txt'),
      );
    });

    test('counts up when (1) is taken too', () {
      File(path('notes.txt')).createSync();
      File(path('notes(1).txt')).createSync();
      expect(
        crypt.encryptDataToFileSync(Uint8List(1), path('notes.txt')),
        path('notes(2).txt'),
      );
    });

    test('adds (1) at the end of a name without a dot', () async {
      File(path('secret')).createSync();
      expect(
        await crypt.encryptDataToFile(Uint8List(1), path('secret')),
        path('secret(1)'),
      );
      expect(
        await crypt.encryptDataToFile(Uint8List(1), path('secret')),
        path('secret(2)'),
      );
    });

    test('leaves folder names alone', () async {
      Directory(path('john.doe')).createSync();
      File(path('john.doe/notes')).createSync();
      expect(
        await crypt.encryptDataToFile(Uint8List(1), path('john.doe/notes')),
        path('john.doe/notes(1)'),
      );
    });

    test('treats a leading dot as part of the name', () {
      File(path('.env')).createSync();
      expect(
        crypt.encryptDataToFileSync(Uint8List(1), path('.env')),
        path('.env(1)'),
      );
    });

    test('decrypting secret.aes next to an existing secret', () {
      crypt.encryptDataToFileSync(Uint8List(1), path('secret.aes'));
      File(path('secret')).createSync();
      expect(crypt.decryptFileSync(path('secret.aes')), path('secret(1)'));
    });
  });

  group('Empty data', () {
    final crypt = AesCrypt('password')..setOverwriteMode(AesCryptOwMode.on);

    test('decryptDataFromFileSync', () {
      crypt.encryptDataToFileSync(Uint8List(0), path('a.aes'));
      expect(crypt.decryptDataFromFileSync(path('a.aes')), isEmpty);
    });

    test('decryptDataFromFile', () async {
      await crypt.encryptDataToFile(Uint8List(0), path('a.aes'));
      expect(await crypt.decryptDataFromFile(path('a.aes')), isEmpty);
    });

    test('decryptTextFromFileSync', () {
      crypt.encryptTextToFileSync('', path('a.aes'));
      expect(crypt.decryptTextFromFileSync(path('a.aes')), '');
      expect(crypt.decryptTextFromFileSync(path('a.aes'), utf16: true), '');
    });

    test('decryptTextFromFile', () async {
      await crypt.encryptTextToFile('', path('a.aes'));
      expect(await crypt.decryptTextFromFile(path('a.aes')), '');
    });

    test('decryptFileSync and decryptFile with an empty file', () async {
      File(path('empty.txt')).createSync();
      crypt.encryptFileSync(path('empty.txt'), path('a.aes'));
      crypt.decryptFileSync(path('a.aes'), path('out1.txt'));
      await crypt.decryptFile(path('a.aes'), path('out2.txt'));
      expect(File(path('out1.txt')).lengthSync(), 0);
      expect(File(path('out2.txt')).lengthSync(), 0);
    });
  });

  group('Short text', () {
    final crypt = AesCrypt('password')..setOverwriteMode(AesCryptOwMode.on);

    test('one character decrypts', () {
      crypt.encryptTextToFileSync('a', path('a.aes'));
      expect(crypt.decryptTextFromFileSync(path('a.aes')), 'a');
      crypt.encryptTextToFileSync('a', path('a.aes'), utf16: true);
      expect(crypt.decryptTextFromFileSync(path('a.aes'), utf16: true), 'a');
    });

    // Bytes that are not valid text, some of them starting like a byte order
    // mark. These used to throw a RangeError from reading past the end.
    final invalid = <String, (List<int>, bool)>{
      'UTF-8 [0xEF]': ([0xEF], false),
      'UTF-8 [0xEF, 0xBB]': ([0xEF, 0xBB], false),
      'UTF-8 [0xFE]': ([0xFE], false),
      'UTF-16 with an odd number of bytes': ([0x00], true),
      'UTF-16 ending in half a character': ([0xD8, 0x3D], true),
    };
    for (final MapEntry(key: name, value: (bytes, utf16)) in invalid.entries) {
      test('$name throws a FormatException', () {
        crypt.encryptDataToFileSync(Uint8List.fromList(bytes), path('a.aes'));
        expect(
          () => crypt.decryptTextFromFileSync(path('a.aes'), utf16: utf16),
          throwsFormatException,
        );
      });
    }
  });

  group('sha256 and hmacSha256', () {
    final crypt = AesCrypt();
    String hex(List<int> bytes) =>
        bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

    test('hash empty data', () {
      expect(
        hex(crypt.sha256(Uint8List(0))),
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      );
      expect(
        hex(
          crypt.hmacSha256(Uint8List.fromList('key'.codeUnits), Uint8List(0)),
        ),
        '5d5d139563c95b5967b9bd9a8c9b233a9dedb45072794cd232dc1b74832607d0',
      );
    });

    test('hash a view into a larger buffer', () {
      final buffer = Uint8List.fromList(List.generate(100, (i) => i));
      final view = Uint8List.sublistView(buffer, 10, 30);
      expect(crypt.sha256(view), crypt.sha256(Uint8List.fromList(view)));
      final key = Uint8List.fromList('key'.codeUnits);
      expect(
        crypt.hmacSha256(key, view),
        crypt.hmacSha256(key, Uint8List.fromList(view)),
      );
    });
  });
}
