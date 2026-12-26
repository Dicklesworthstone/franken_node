"""Reference expectations for shared Node/Web pipelines and reusable composition.

These trusted local fixture programs are not sandboxed. Native compatibility
requires the existing project_compat_runner.py and a real FRANKEN_NODE_BIN.
No reference runtime is substituted for the native candidate.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / 'fixtures/compatibility/projects/stream-pipeline.corpus.json'
NATIVE_BIN = os.environ.get('FRANKEN_NODE_BIN')

# Operator decisions for these trusted projects. Neither the guest source nor
# changes to its expected files can add permissions. The only directory
# grants are listed separately below and checked against the full delta.
OUTPUTS = {
    'pipeline-web-package-to-node-file': 'records.jsonl',
    'pipeline-esm-conditional-web-sink': 'values.txt closed.txt',
    'pipeline-callback-web-file-output': 'output.txt closed.txt',
    'pipeline-web-source-function-sink': 'sum.txt',
    'pipeline-web-failure-retains-accepted-output': 'accepted.txt cancelled.txt',
    'pipeline-generic-web-readable-package': 'bytes.txt',
    'pipeline-generic-web-transform-esm': 'transformed.txt',
    'compose-package-reusable-transform': 'output.txt',
    'compose-esm-unicode-file-chain': 'output.txt receipt.txt',
    'compose-readable-operator-package': 'output.txt',
    'compose-package-async-sink-close': 'records.jsonl closed.txt',
    'compose-package-failure-after-accepted-output': 'output.txt failed.txt',
    'fs-callback-package-descriptor-transfer': 'result.txt',
    'fs-callback-esm-package-inventory': 'inventory.json',
    'fs-callback-package-promisified-vectors': 'vector.txt report.json',
    'fs-callback-async-filtered-build': 'published.txt',
    'fs-callback-closed-descriptor-failure': 'failure.json',
    'promise-write-package-publication': 'release.txt complete.txt',
    'promise-write-esm-view-append': 'result.txt',
    'promise-write-package-preflight': 'release.txt',
    'promise-write-package-borrowed-handle': 'data.txt',
    'promise-write-package-cancelled-append': 'result.txt producer.closed',
    'descriptor-package-authenticated-byte-views': 'data.txt receipt.json',
    'file-web-package-text-pipeline': 'result.txt sink.closed',
    'file-web-esm-byob-manifest': 'manifest.json',
    'file-web-package-cancel-cursor': 'cursor.json',
    'file-web-package-sink-failure': 'accepted.txt failure.json',
    'diagnostics-named-package-publication': 'report.json',
    'diagnostics-esm-promise-lifecycle': 'trace.json',
    'diagnostics-callback-package-store-scope': 'answer.txt events.json',
    'diagnostics-concurrent-package-contexts': 'concurrent.json',
    'recursive-readdir-package-workspace-index': 'workspace.json',
    'recursive-readdir-esm-typed-inventory': 'data-index.txt',
    'recursive-readdir-callback-template-build': '',
    'recursive-readdir-promisified-alias-inventory': 'aliases.txt',
    'recursive-readdir-failure-preserves-published-index': 'recovery.txt',
    'callback-dir-package-manifest-index': 'index.json',
    'callback-dir-esm-shared-cursor': 'entries.txt',
    'callback-dir-parse-failure-cleanup': 'recovered.txt',
    'callback-dir-early-close-package': 'first.txt',
    'path-win32-package-manifest': 'manifest.txt',
    'path-win32-conditional-esm': 'build.json',
    'path-win32-shared-mutation': 'paths.txt',
    'path-win32-network-share': 'network.json',
    'path-win32-validation-before-publication': 'published.txt',
    'byob-package-file-source-reuses-caller-storage': 'copy.txt receipt.json',
    'byob-esm-typed-minimum-and-core-reexports': 'typed.json',
    'byob-tee-unicode-codec-and-binary-consumer': 'text.txt bytes.txt',
    'byob-cancel-awaits-package-cleanup': 'cleanup.txt cancel.json',
    'byob-incomplete-record-preserves-published-output': 'recovered.txt',
    'constructor-signal-cjs-prefix': 'output.txt source-cleanup.txt receipt.json',
    'constructor-signal-esm-transform': 'output.txt teardown.txt receipt.json',
    'constructor-signal-iterable-owner': 'records.txt iterator-cleanup.txt',
    'constructor-signal-delayed-resource': 'target.txt lifecycle.txt',
    'constructor-signal-completed-sink': 'output.txt receipt.json',
    'read-lines-cjs-jsonl-index': 'index.json receipt.txt',
    'read-lines-esm-range': 'range.json',
    'read-lines-package-failure-recovery': 'recovered.json',
    'read-lines-shared-file-pipeline': 'output.txt receipt.json',
    'read-lines-cancelled-package-export': 'export.txt receipt.json',
    'file-stream-completed-owner': 'output.txt receipt.json',
    'lazy-cursor-record-export': 'export.jsonl receipt.json',
    'esm-cursor-byte-view-export': 'out.txt receipt.json',
    'mixed-promises-package-build': 'out.txt receipt.json',
    'web-preaborted-reader-releases-file': 'cancel.txt receipt.txt',
    'web-preaborted-esm-sink-aborts-file': 'staged.txt abort.txt receipt.txt',
    'web-preaborted-duplex-cleans-both-resources': 'stage.txt read-release.txt write-release.txt receipt.txt',
    'web-live-signal-export-finishes-normally': 'export.txt receipt.txt',
    'web-pipeline-keeps-accepted-byte-prefix': 'partial.txt receipt.txt',
    'web-pipeline-keeps-scoped-object-record': 'partial.jsonl receipt.txt',
    'zlib-package-promisified-archive': 'restored.txt receipt.txt',
    'zlib-esm-package-reexports': 'output.txt receipt.txt snapshot.txt',
    'zlib-package-corruption-preserves-publication': 'error.txt',
    'zlib-package-codec-registry-and-dictionary': 'output.txt dictionary.txt',
    'zlib-package-streamed-crc32-manifest': 'manifest.json',
    'zlib-esm-checksum-refuses-corrupt-publication': 'receipt.txt',
    'mime-commonjs-content-manifest': 'manifest.json',
    'mime-esm-captured-class-and-quoted-profile': 'headers.txt receipt.json',
    'mime-parameter-rejection-preserves-publication': 'rejection.txt',
    'mime-live-parameter-registry': 'parameters.json',
    'buffer-validation-rejects-decoy-window': 'validation.txt',
    'buffer-validation-esm-unicode-window': 'inspection.json published.txt',
    'buffer-validation-does-not-use-replaced-decoder': 'receipt.json',
    'buffer-validation-file-manifest': 'manifest.json',
    'buffer-validation-framed-records': 'classifications.json',
    'promised-source-package-asset': 'asset.txt complete.txt',
    'promised-source-esm-record-transform': 'rows.jsonl complete.txt',
    'promised-source-rejection-closes-descriptor': 'staged.txt cleanup.txt failure.txt',
    'promised-source-callback-return-and-completion': 'callback.txt receipt.txt',
    'promised-source-ordinary-stream-control': 'ordinary.txt',
    'mixed-pair-cjs-protocol': 'reply.txt complete.txt',
    'mixed-pair-scoped-esm': 'records.txt receipt.json',
    'mixed-pair-nested-blob': 'archive.txt command.txt receipt.txt',
    'mixed-pair-rejection-cleanup': 'accepted.txt cleanup.json read-resource.txt write-resource.txt',
    'timers-promisified-package-retry': 'export.json attempts.txt',
    'timers-esm-cooperative-batches': 'rows.jsonl progress.txt',
    'timers-cancelled-backoff-preserves-publication': 'staged.txt failure.txt cleanup.txt',
    'timers-unref-package-does-not-pin-exit': '',
    'timers-callback-control': 'result.txt',
}

# Some projects generate inputs or rename an intermediate file. Compare the
# full filesystem delta with the references even for files missing at exit.
# Grant the timer callback its exact destination so a blocked write cannot
# hide a callback that should never have fired.
TRANSIENT_WRITES = {
    'fs-callback-package-descriptor-transfer': 'copy.txt',
    'promise-write-package-publication': 'release.txt.pending',
    'read-lines-esm-range': 'input.bin',
    'buffer-validation-file-manifest': 'invalid.bin',
    'timers-unref-package-does-not-pin-exit': 'late.txt',
}

# Symlink creation changes a directory entry. Both captured inputs in this
# isolated tree have independent byte assertions. File-only denial is tested
# below. The staged template directory starts empty on every runtime.
ALIAS_CASE = 'recursive-readdir-promisified-alias-inventory'
OUTPUT_ROOTS = {
    ALIAS_CASE: 'tree',
    'recursive-readdir-callback-template-build': 'dist',
}


class PipelineProjectTests(unittest.TestCase):
    corpus_path = CORPUS
    case_count = 7

    def test_complete_projects_with_independent_file_expectations(self):
        corpus = json.loads(self.corpus_path.read_text(encoding='utf-8'))
        self.assertEqual(corpus['schema_version'], 'franken-node/project-compat-corpus/v1')
        self.assertEqual(len(corpus['cases']), self.case_count)
        self.assertEqual(len({case['id'] for case in corpus['cases']}), self.case_count)
        self.assertTrue(all(len(case['files']) > 1 and case['expected']['files'] for case in corpus['cases']))
        for case in corpus['cases']:
            for path in OUTPUTS[case['id']].split():
                self.assertIsNotNone(case['expected']['files'].get(path), (case['id'], path))
            if case['id'] in TRANSIENT_WRITES:
                path = TRANSIENT_WRITES[case['id']]
                self.assertNotIn(path, case['files'])
                self.assertIsNone(case['expected']['files'].get(path))

    @unittest.skipUnless(shutil.which('node'), 'requires a real Node reference')
    def test_every_project_matches_exact_streams_exit_status_and_files(self):
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith('FRANKEN_NODE_') and key not in
                       {'NODE_OPTIONS', 'NODE_PATH', 'BUN_OPTIONS', 'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES'}}
        corpus = json.loads(self.corpus_path.read_text(encoding='utf-8'))
        for case in corpus['cases']:
            with self.subTest(case=case['id']), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                for name, source in case['files'].items():
                    target = root / name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(source.encode('utf-8'))
                result = subprocess.run([shutil.which('node'), './' + case['entry']], cwd=root,
                                        env=environment, capture_output=True, timeout=15, check=False)
                expected = case['expected']
                self.assertEqual(result.returncode, expected['exit_code'], result.stderr)
                self.assertEqual(result.stdout, expected['stdout'].encode('utf-8'))
                self.assertEqual(result.stderr, expected['stderr'].encode('utf-8'))
                for name, contents in expected['files'].items():
                    target = root / name
                    self.assertFalse(target.is_symlink(), name)
                    if contents is None:
                        self.assertFalse(target.exists(), name)
                    else:
                        self.assertEqual(target.read_bytes(), contents.encode('utf-8'), name)

    def run_native_project(self, directory, arguments):
        # The runner reads FRANKEN_NODE_BIN directly. Check that the run
        # actually used this executable, including for relative build paths.
        native = shutil.which(str(ROOT / NATIVE_BIN) if os.path.dirname(NATIVE_BIN) else NATIVE_BIN)
        self.assertIsNotNone(native, f'FRANKEN_NODE_BIN is not executable: {NATIVE_BIN!r}')
        node = shutil.which('node')
        self.assertIsNotNone(node, 'native project comparisons require a Node reference')
        command = [sys.executable, str(ROOT / 'scripts/project_compat_runner.py'),
                   '--corpus', str(self.corpus_path),
                   '--node', node, '--compare-filesystem',
                   '--artifacts-dir', str(Path(directory) / 'results'), *arguments]
        bun = shutil.which('bun')
        if bun:
            command.extend(['--bun', bun])
        result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=180, check=False)
        self.assertIn(result.returncode, (0, 1), result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(Path(report['candidate']['path']), Path(native).resolve(strict=True))
        for row in report['results']:
            with self.subTest(reference_case=row['id']):
                self.assertEqual(row['reference']['differences'], [])
                if bun:
                    self.assertEqual(row['reference_disagreements'], [])
                    self.assertEqual(row['bun']['differences'], [])
                else:
                    self.assertNotIn('bun', row)
                    self.assertNotIn('reference_disagreements', row)
        return result.returncode, report

    @unittest.skipUnless(NATIVE_BIN, 'set FRANKEN_NODE_BIN for actual native execution')
    def test_actual_native_project_runner(self):
        with tempfile.TemporaryDirectory() as directory:
            command = []
            corpus = json.loads(self.corpus_path.read_text(encoding='utf-8'))
            for case in corpus['cases']:
                for path in OUTPUTS[case['id']].split():
                    command.extend(['--grant-output', case['id'], path])
                if case['id'] in TRANSIENT_WRITES:
                    command.extend(['--grant-output', case['id'], TRANSIENT_WRITES[case['id']]])
                if case['id'] == 'recursive-readdir-callback-template-build':
                    command.extend(['--stage-output-dir', case['id'], 'dist'])
                if case['id'] in OUTPUT_ROOTS:
                    command.extend(['--grant-output-root', case['id'], OUTPUT_ROOTS[case['id']]])
            exit_code, report = self.run_native_project(directory, command)
            self.assertEqual(report['selected_case_count'], self.case_count)
            self.assertEqual([row['id'] for row in report['results']],
                             [case['id'] for case in corpus['cases']])
            for row in report['results']:
                with self.subTest(case=row['id']):
                    self.assertEqual(row['candidate']['differences'], [])
                    self.assertEqual(row['candidate']['filesystem_delta']['status'], 'complete')
                    if row['id'] in OUTPUT_ROOTS:
                        self.assertEqual(report['output_roots'][row['id']], [OUTPUT_ROOTS[row['id']]])
                    if OUTPUTS[row['id']] or row['id'] in TRANSIENT_WRITES or row['id'] in OUTPUT_ROOTS:
                        self.assertEqual(row['candidate']['output_grant_receipt']['status'], 'matched')
                    if row['id'] == ALIAS_CASE:
                        delta = json.loads(Path(row['candidate']['filesystem_delta']['artifact']).read_bytes())
                        self.assertEqual(set(delta), {'aliases.txt', 'tree/alias'})
                        self.assertEqual(delta['tree/alias']['after']['kind'], 'symlink')
            self.assertEqual(exit_code, 0, report['transcript']['phase_counts'])
            self.assertEqual(report['passing_cases'], self.case_count)
            self.assertEqual(report['verdict'], 'PASS')


class CompositionProjectTests(PipelineProjectTests):
    # Apply the same exact-output and opt-in native checks to the new cohort.
    # The original pipeline corpus and its seven-case requirement are unchanged.
    corpus_path = ROOT / 'fixtures/compatibility/projects/stream-compose.corpus.json'
    case_count = 5


class CallbackFilesystemProjectTests(PipelineProjectTests):
    # Callback-based file workflows use the same exact-output and native gate.
    corpus_path = ROOT / 'fixtures/compatibility/projects/fs_callbacks.corpus.json'
    case_count = 5


class PromiseFilesystemWriteProjectTests(PipelineProjectTests):
    # Exercise the shared descriptor writer without changing any prior cohort.
    corpus_path = ROOT / 'fixtures/compatibility/projects/fs_promise_writes.corpus.json'
    case_count = 10


class DiagnosticsProjectTests(PipelineProjectTests):
    # Shared diagnostics are exercised across package and ESM boundaries.
    corpus_path = ROOT / 'fixtures/compatibility/projects/diagnostics.corpus.json'
    case_count = 4


class RecursiveReaddirProjectTests(PipelineProjectTests):
    # Nested package discovery must produce complete files, not a shallow list.
    corpus_path = ROOT / 'fixtures/compatibility/projects/fs_recursive_readdir.corpus.json'
    case_count = 9

    @unittest.skipUnless(NATIVE_BIN, 'set FRANKEN_NODE_BIN for actual native execution')
    def test_exact_file_grant_cannot_create_an_alias(self):
        with tempfile.TemporaryDirectory() as directory:
            exit_code, report = self.run_native_project(directory, [
                '--case', ALIAS_CASE, '--grant-output', ALIAS_CASE, 'tree/alias',
                '--grant-output', ALIAS_CASE, 'aliases.txt',
            ])
            self.assertEqual(exit_code, 1)
            self.assertNotIn('output_roots', report)
            self.assertEqual(report['verdict'], 'FAIL')
            row, = report['results']
            native = row['candidate']
            self.assertEqual(native['output_grant_receipt']['status'], 'matched')
            self.assertNotEqual(native['exit_code'], 0)
            self.assertEqual(native['stdout_bytes'], 0)
            self.assertEqual(native['filesystem_delta']['status'], 'complete')
            self.assertEqual(native['filesystem_delta']['changed_paths'], 0)
            receipt = json.loads(Path(native['receipt_path']).read_bytes())
            self.assertIn(b'capability denied: fs_write', Path(receipt['stderr_path']).read_bytes())


class WindowsPathProjectTests(PipelineProjectTests):
    # First-class namespaces are shared by package imports and escaped helpers.
    corpus_path = ROOT / 'fixtures/compatibility/projects/path-win32.corpus.json'
    case_count = 5


class ByteStreamProjectTests(PipelineProjectTests):
    # Caller-owned buffers and byte tees use the same shared runtime owner.
    corpus_path = ROOT / 'fixtures/compatibility/projects/stream-byob.corpus.json'
    case_count = 5


class ConstructorSignalProjectTests(PipelineProjectTests):
    # Constructor signals must cancel pipelines and complete owned cleanup.
    corpus_path = ROOT / 'fixtures/compatibility/projects/stream-constructor-signals.corpus.json'
    case_count = 5


class ReadLinesProjectTests(PipelineProjectTests):
    # File lines use the shared descriptor, stream, decoder and readline owners.
    corpus_path = ROOT / 'fixtures/compatibility/projects/fs-read-lines.corpus.json'
    case_count = 6


class IterableStreamProjectTests(PipelineProjectTests):
    # Cursor records must be read exactly once through shared stream pipelines.
    corpus_path = ROOT / 'fixtures/compatibility/projects/stream-iterables.corpus.json'
    case_count = 3


class WebAdoptionProjectTests(PipelineProjectTests):
    # Web endpoint resources must be released before an aborted adapter closes.
    corpus_path = ROOT / 'fixtures/compatibility/projects/stream-web-adoption.corpus.json'
    case_count = 6


class ZlibExportProjectTests(PipelineProjectTests):
    # Package helpers pass native codec functions as values and promisify them.
    corpus_path = ROOT / 'fixtures/compatibility/projects/zlib-exports.corpus.json'
    case_count = 6


class MIMEProjectTests(PipelineProjectTests):
    # HTTP-facing packages share the canonical util MIME records and parameters.
    corpus_path = ROOT / 'fixtures/compatibility/projects/util-mime.corpus.json'
    case_count = 4


class BufferValidationProjectTests(PipelineProjectTests):
    # Validate actual package byte windows before publishing text outputs.
    corpus_path = ROOT / 'fixtures/compatibility/projects/buffer-validation.corpus.json'
    case_count = 5


class PromisedSourceProjectTests(PipelineProjectTests):
    # Promised package data uses the existing shared stream converter/owner.
    corpus_path = ROOT / 'fixtures/compatibility/projects/stream-promised-sources.corpus.json'
    case_count = 5


class DuplexPairProjectTests(PipelineProjectTests):
    # Package transports normalize endpoints through the shared stream bridge.
    corpus_path = ROOT / 'fixtures/compatibility/projects/stream-duplex-pairs.corpus.json'
    case_count = 4


class TimerSchedulerProjectTests(PipelineProjectTests):
    # Package backoff and yielding share the canonical native timer operations.
    corpus_path = ROOT / 'fixtures/compatibility/projects/timer-scheduler.corpus.json'
    case_count = 5


if __name__ == '__main__':
    unittest.main()
