"""Guard the reviewed 26-path Python line-ending transport at exact registry endpoints.

The before image is reconstructed entirely from the installed line-feed source.
The historical cohort receipts explain the constants and are never opened here.
"""

from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from verifier.core import namespace
from verifier.runtime import (
    namespace_manifest,
    package_manifest,
    package_source_profile_carry as carry,
    tier_zero_manifest,
    tier_zero_profile,
)

GIT_CLEAN_TRANSPORT_OPERATION = "TRANSPORT_REVIEWED_PYTHON_LINE_ENDINGS_4004"
_BEFORE = "sha256:4004bf2a440eaed1a943604ccf383d902c42de129bd2b1b580c777ac99880c6b"
_AFTER = "sha256:cacfcb5769d9dcdf284c2cf09f0e806211384665301dd220829982e5172d0573"
_LEDGER = "sha256:331b91c04ed942df8333eb264bf1eb6884065ad53c218f10a5d7c88438dffa57"
_PREFIX = "GIT_CLEAN_TRANSPORT_4004"

# Each source record holds prior/current byte digests, location-free syntax tree
# digest, number of line feeds, and half-open ranges of prior unpaired line feeds.

SOURCE_STAGE_DIGEST = 'sha256:47e400da6e136f739c7b7a07af013a3abdb6e0d575701e5eca1adc41214dd7b7'
HISTORICAL_PROOF_DIGEST = 'sha256:b122666f17a6073fd4d4bf13cfe4cfd38f89fe60ae162a9d6fa2000846bc7b78'
SOURCE_SCOPE = {'tests/test_namespace_refutation.py': ('sha256:f7d587abaf875230caf924db77060cd06c0431fbbfdef0a952596f40d859aa2d',
                                        'sha256:2e3eadc9aa65b28cfc800f8c18ae816e4d76190e06646583a0bb88cf225c0a9b',
                                        'sha256:6a2341ad76b9c4b2b4114f9c09ad849f6cc1c494248c72dc3885345a2aa5f0e0',
                                        1561,
                                        ()),
 'tests/test_native_language_extensions_batch_three.py': ('sha256:8d222e67f75c444c94e1318914b038b88c40f036d384244b43805227b64a9896',
                                                          'sha256:48cb865515ce6f1f1eadb54c5ea922e5a488e69ef0ffa7236583fbecf743d268',
                                                          'sha256:9c2d8d8a1d313fb57e3632ed845023fa3565a130769008154a80f538ad2c9867',
                                                          903,
                                                          ()),
 'tests/test_native_language_extensions_batch_two.py': ('sha256:32e6ee003f71f82aadfdead634662d2bbe611bf88e135e0b6624477df8f04665',
                                                        'sha256:55e8bb84f67b86d042446cd105acd758bb0510d0d4f99b75e86b7c7ad39b3039',
                                                        'sha256:65c60b95b67cc6ce0e86671db570d902811367f44d67d75e7ca32a8cad2c8b34',
                                                        512,
                                                        ()),
 'tests/test_native_language_package_dispatch_batch_three.py': ('sha256:679309acb8b6bfb0e35a4be032e26f50d9f2d896def3d193aedd3f1e621f08e4',
                                                                'sha256:7c4abfb917f00e474242ef5e52081e38e8c012c794c909b87d7c2903e5f24d87',
                                                                'sha256:033a8e6254ed619f212386efa600b538df6c1ac16584334d2bf99bc50c3c58ac',
                                                                397,
                                                                ()),
 'tests/test_native_language_top24_adapters.py': ('sha256:f5d894a80c2922871f1ae71efe7290a21de01584e72a1bdddc5e48b7bb40cd14',
                                                  'sha256:4f506293f42b5db4d8a6a82204495cfcbfadbe26943074d6851fe9f4958129d9',
                                                  'sha256:2736505407499af3ccfbb4d9f941dd673988f6566d38386e18b4561018967c77',
                                                  342,
                                                  ()),
 'tests/test_package_emulator_control_execution.py': ('sha256:b622c0444b9bd529a86f01f0139b25d0e261c905e6b29471021ad6c3879e16d5',
                                                      'sha256:20d7c5da8339f9c4ec354b5acb6018351182d1641355e5202716dc2b5272c101',
                                                      'sha256:e9ffcb64f22ffe06617569ee92d88446d9fede5da8dd9677eda6186307326293',
                                                      1602,
                                                      ()),
 'tests/test_package_execution_roles.py': ('sha256:a4274a797793357d3e670a72793944cdf626eaffc59901dc459afdcd0e3143e7',
                                           'sha256:a2b508c166edf81f9e0608816a1aef96851c2979d3f7243171ec685aada2c802',
                                           'sha256:30c18dbbb8759c782329310aa617c682e9130ef3e0e3e1fed401e117dacccb00',
                                           276,
                                           ()),
 'tests/test_package_execution_source_integrity.py': ('sha256:b5f3f1e54c729b3f3b4ca2945cd4da7da1182cd78d9f4070ee5055995429c37d',
                                                      'sha256:ccefa7919f776bb2723e705522add64cdef0da80ae99b40b39140596d0a6201d',
                                                      'sha256:c151a20e6e29d89c443ec69a9e12c7d19be512bd4dbbff93bfc94b1eb695b3e0',
                                                      293,
                                                      ()),
 'tests/test_package_manifest_refresh.py': ('sha256:9225730e4885946e3ab9bcabca5549e5b0ca6e09f680c3416e06f22d7b4e59ee',
                                            'sha256:58e474927662c5b9aacb1f5933299038527a85469d7b8294f5b25149ff785975',
                                            'sha256:c120c01997e8afffbf0c975a81588af4b528aa530faae36f1cd6bb815e4f0d5b',
                                            2342,
                                            ((2241, 2342),)),
 'tests/test_package_namespace_review.py': ('sha256:549a77f6336f8f215515e8606cdba3e5de06172e5284dc7f81bcaf871030bfa9',
                                            'sha256:78520a1f74d9caaf3cc95ceab1c71ba29b8ef455dd923b2c44abccdfe1d240cf',
                                            'sha256:8d4f036c1fc627fbaed8ba5961544d80e731c652e6868c6660071cfb93c98b62',
                                            1219,
                                            ()),
 'tests/test_package_original_kind_catalog.py': ('sha256:c10f9b3e5a8d1ddfd7174e92711be9322622a4f9e2210b5220e50db3ea77f5b7',
                                                 'sha256:f37c5a2d6b60057a9810259c5e6a14d7475b815343a7f59b9509843fe226821a',
                                                 'sha256:02f6119d77a2f2e27b852ddd81f61331d09fab6bb289975827647ecfe0eeae60',
                                                 2143,
                                                 ()),
 'tests/test_package_original_kind_catalog_experiments_hardware.py': ('sha256:04b8bba3314c5c9fb278de2adde11a993e6b8732140079416b29b04756ce5e0d',
                                                                      'sha256:a5c58a2afcc4da2a5994282cf948c24397de9f67bb7263a512d4d2faf70b714a',
                                                                      'sha256:b95767d5c73cb6fdb7034e1fba5eab50d9804cf6dfd3fb156f62201320eed1af',
                                                                      1192,
                                                                      ()),
 'tests/test_package_original_kind_review.py': ('sha256:de521511886c43f9234d99dd5706eaa0c793109f598ac3a67b02e732dac2d076',
                                                'sha256:69c0f6916e1c4085ce9e1de63c9c2ce5fad2c650c9df21e8222e0554fe373cb0',
                                                'sha256:c245cc9f7976e2b9546887b8de9496bd0ddee96e9a4bf509166d2ecff045e7a4',
                                                1219,
                                                ()),
 'tests/test_package_original_review_computation.py': ('sha256:2e26f065b1fc6ae875310d7aaf5c7a914a070577889634ff0bd396c6d23ec5d9',
                                                       'sha256:b01a80817216151264fa30988115790dfa0e93feb456e1c827584928f92842ba',
                                                       'sha256:103345cc748386d28377243c4ebaad021d8d09f1a3f1bd9192566948ca36872c',
                                                       1031,
                                                       ()),
 'tests/test_package_original_review_people.py': ('sha256:59b61ce38d01f5d0c2754fbd686a51aa93e036a846856b56be875c4a73da0719',
                                                  'sha256:9c82dfb83b6949f58e9544245017f1511cf931fda2929f0e7b37e3a6ea8ef2ae',
                                                  'sha256:61a317d2d060f853ace257a5ede4ecfd00aedbf0eee64b43f7f74d2be26cb111',
                                                  818,
                                                  ()),
 'tests/test_package_original_review_systems.py': ('sha256:acf78ad21d273a83f1bad36b8c5fbfc4dd7355e5349c60b8acd74e9299779115',
                                                   'sha256:168386f1f52ab6786df6a9a57104787efec3f8a122c404032d1e0b571c121caa',
                                                   'sha256:b0bbe2abccefdd0d4a725c745d4e3d53cc758b30cc1313b8e96e1231614dc7bf',
                                                   820,
                                                   ()),
 'tests/test_package_review_stage_gaps.py': ('sha256:ebf09c097d07a904c54760afb6f15592ec88e41a749fbe256a4f3fc3ee498881',
                                             'sha256:404b98a114c01dbb1730868ffac92252bde21c812864ab34033cbc7118ad5bb3',
                                             'sha256:a188c71e9d9836b2facac16ed54558db1052410f3d68068b7130517f64763d2d',
                                             261,
                                             ()),
 'tests/test_package_semantic_review_admission.py': ('sha256:08d98409995db6b7aa8595f19dbe7998f29a90191b5c70f174440722eb990a0a',
                                                     'sha256:986455bd91dca36a6b6935a22e783002613f6ab0d4296426899f5863303133f8',
                                                     'sha256:fc706971f7d0b858b264923df820612b0d3d7f105685235397b46ff37ad85986',
                                                     1778,
                                                     ()),
 'tests/test_package_semantic_review_commands.py': ('sha256:a87a3cd7bda37aaf5e98647ec54e0c116410d38b4669617466bca4125d967ce6',
                                                    'sha256:0da63b32df71b2ac0ec0f8c8b9a203db84eeac25104b32b9562ec85a61cec553',
                                                    'sha256:1de823f0e126ae14a01f6d0f477c3950bf297d28fe49585b974483159552522f',
                                                    1274,
                                                    ()),
 'tests/test_package_semantic_review_hardware_cli.py': ('sha256:ac225ea9c66636fd402b18d393b12cd2699590189eb527c031880fd146a7bbf7',
                                                        'sha256:e145fa8a5cbb41dfaac675218b5ec0ea033b3c73009e4d5359c25663e3c4729c',
                                                        'sha256:75364e6ab0844cb640768a24eeb0e6015e42a056a4e17c4f23810ba6fdbd33c6',
                                                        1137,
                                                        ()),
 'tests/test_package_semantic_review_operations.py': ('sha256:a11d965904e4156cc864cfa658d7e73bf1b4ac581f735dc44df75d26c7cde374',
                                                      'sha256:5c42ffc06c65c639744a4f2b62afed301045c5986e2bb11bc7d18da6eb8c20eb',
                                                      'sha256:9df599db03ef4710e161cfe38a2ca7d42f59a845d8f3ced2bb06a745232c9617',
                                                      1794,
                                                      ()),
 'tests/test_package_semantic_review_scripts.py': ('sha256:1d5393f5f3fc9e27ae756166fc372c327c1cf85357324ddfe223e015339eb302',
                                                   'sha256:decfa0441db8362e0c584a1e392100a8ea1c9e9067179163ccbd4379dda2aa38',
                                                   'sha256:73271b0690c5cbe06424a0e1ed00ad5a657d7c903921854f6bc112527aab6d45',
                                                   973,
                                                   ()),
 'tests/test_package_source_profile_pending.py': ('sha256:44cd2816657205c65a420ebbae31eba8a53985d66cc86e5398a0d92efd3a72e3',
                                                  'sha256:fbfbe6e436c31be0701af4fee9cfd6868c18fe04d2ebfd1746088b5e8dd2f52d',
                                                  'sha256:db95609e431dfcd3289e1f223bfececeae85d4cd510b4fedb208f164eb3dc11e',
                                                  11244,
                                                  ((0, 6711),
                                                   (6712, 8397),
                                                   (8581, 9104),
                                                   (9105, 9860),
                                                   (9861, 9927),
                                                   (9928, 11244))),
 'tests/test_pending_profile_route.py': ('sha256:e94b4f1ca2cf4c10d402b7e362602aeff76075de8ab9b7bd561425d70e02c59c',
                                         'sha256:c3915f6ad9fd69bf2673a7f133924ca143f2bb2e2706972b042b798a380d075d',
                                         'sha256:6016dbdff00ee2045573ce59314b04e94674ad9d37d5d3707be4e9ed1fe2a5f1',
                                         238,
                                         ()),
 'tests/test_runner_adversarial.py': ('sha256:f94e79e2ae386cfa803320e5f509f1b0fb252e3415a6b75e0cabf12909012a92',
                                      'sha256:05741c1384403651f0f9eb2f5913c45ebb69628f777b728d5a34f7aa93c52c6f',
                                      'sha256:3bd0dc8f4837e3ea7b8d1dbb8e27fe45a0d6b7f90b5d5a93c3c125250975e47e',
                                      1249,
                                      ()),
 'tests/test_tier_zero.py': ('sha256:4c2a626fea212c424b4430fe67950f579992cea91ec9a62c2da02e8fb76fd414',
                             'sha256:90b9e807f557829f73225c6561b143cc96154ae5cf9aaf9dba1a3f3e0812ed96',
                             'sha256:9d59d729047a03307757bc2963fde7e8fdef3a462dcd14980216ac2c2e365f84',
                             1160,
                             ())}
EXCLUDED_SCOPE = {'tests/test_package_harness_applicability.py': ('sha256:73227c96507ca7c793e5b6ddce1577ea9c007009785a5aee400889e0c2a49bfd',
                                                 'sha256:ebce1ea53593fb996492ab10b79cab206a481aefd4dbec734e7b393646df82da',
                                                 'sha256:75cd6bdd89102096dd4ea6c606db63720bf45d2f785298d35b00955bfd1139d5'),
 'tests/test_package_original_kind_catalog_repository_assets.py': ('sha256:f9a6d4529c3baaec8156749f7fc9902ead8923904d2a671909fbc2c2a37257b5',
                                                                   'sha256:e931132a11aa2653945100b10b7ca58388473ea7d932f96b8e4a15bb2310e2e9',
                                                                   'sha256:4196887e23eeac3f3e9e7f724078dc23d956567290fb912b9b1ee6f468816d15')}
SELECTED_VECTOR_DIGEST = 'sha256:10732ec10990669aad5ef8efc63501349e2096fc244600d6331b3bbd617de4a7'
EXCLUDED_VECTOR_DIGEST = 'sha256:74f5ed8e73d3ded0e929a1bc2ca2f3004f0de72eb4a8d588e6f9fd706e1dbe5b'
SEMANTIC_PROFILE_DIGEST = 'sha256:0ca23c3a5890f2b1d51d81ed919f6b7ac98eb687f810a162b96dd18cf3a96452'
PROTECTED_PENDING = (('tests/fixtures/package_polish_asset_source_review/before-owner.json',
  'vstd-test-owner-source-review-corpus',
  'classifications',
  'DATA'),
 ('tests/fixtures/package_polish_asset_source_review/provenance.json',
  'vstd-test-owner-source-review-corpus',
  'classifications',
  'DATA'),
 ('tests/fixtures/packaging_current_owner_review/before-owner.json',
  'vstd-test-owner-source-review-corpus',
  'classifications',
  'DATA'),
 ('tests/fixtures/packaging_current_owner_review/provenance.json',
  'vstd-test-owner-source-review-corpus',
  'classifications',
  'DATA'))


_PROVIDERS = (
    (carry, "src/verifier/runtime/package_source_profile_carry.py", "sha256:ae0dd87d94558a9bb7aded31fa42fce4cd69dd757a3f727819faa132a4c20419"),
    (namespace_manifest, "src/verifier/runtime/namespace_manifest.py", "sha256:d0df9457135d200cf8c2637cd189b4269ea2fccb03ff405da20d5c3944285807"),
    (package_manifest, "src/verifier/runtime/package_manifest.py", "sha256:3210df3e8e861037284d9c0ecdf7caaea7be19c3d5149b5d6c2a444323871453"),
    (tier_zero_manifest, "src/verifier/runtime/tier_zero_manifest.py", "sha256:00b1ac7857388b0d94505823f9fae23205781abf3b9a4c03e170dd97882adecf"),
    (tier_zero_profile, "src/verifier/runtime/tier_zero_profile.py", "sha256:87c67b4c9b6129e15dbd7eef0f250f7316f70909878047c1202a4ebd5cde1193"),
    (namespace, "src/verifier/core/namespace.py", "sha256:8b308b945300ba024315875dd9fcd455db72309e269dffc15d5ee47a671358b6"),
)
_ANSWER_FIELDS = (("classification", "classifications"), ("obligations", "obligations"))
_PATH_PINS = (
    {path: item[1] for path, item in SOURCE_SCOPE.items()}
    | {path: item[2] for path, item in EXCLUDED_SCOPE.items()}
    | {path: pin for _, path, pin in _PROVIDERS}
    | {"reasons.vstd": _LEDGER}
)


@dataclass(frozen=True)
class Capture:
    before_digest: str
    review_digest: str
    after: bytes
    rebound_reference_count: int


def _need(test, error):
    carry._need(test, _PREFIX + "_" + error)


def _digest(raw):
    return carry._review_bytes_digest(raw)


def _file_identity(path):
    info = path.lstat()
    _need(info.st_ino != 0 and info.st_nlink == 1, "PHYSICAL_ALIAS")
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _bound_read(root, path):
    target = root / path
    opening = _file_identity(target)
    raw = (carry._read_review_regular(target, root=root, limit=32 * 1024 * 1024)
           if path == "objects.vstd" else carry._read_review_source(root, path))
    _need(_file_identity(target) == opening, "PHYSICAL_SOURCE_MOVED")
    return raw, opening


def _reconstruct(path, raw):
    old, new, semantic, breaks, lf_ranges = SOURCE_SCOPE[path]
    lines = raw.split(b"\n")
    _need(len(lines) == breaks + 1 and b"\r" not in raw, "LINE_ENDING_FORM")
    if not lf_ranges:
        former = b"\r\n".join(lines)
    else:
        unpaired = {i for start, stop in lf_ranges for i in range(start, stop)}
        former = b"".join(
            line + (b"\n" if i in unpaired else b"\r\n")
            for i, line in enumerate(lines[:-1])
        ) + lines[-1]
    _need(former != raw and former.replace(b"\r\n", b"\n") == raw, "LINE_ENDING_FORM")
    _need(_digest(former) == old and _digest(raw) == new, "SOURCE_RECONSTRUCTION")
    for item in (former, raw):
        proof = carry._harness_source_semantic_identity(item)
        _need(proof["semantic_kind"] == "python-location-free-ast"
              and proof["semantic_sha256"] == semantic, "SOURCE_SEMANTIC_IDENTITY")


def _capture_sources(root, *, reconstruct):
    physical = {}
    for path, expected in _PATH_PINS.items():
        raw, identity = _bound_read(root, path)
        _need(_digest(raw) == expected, "SOURCE_DIGEST_DIFFERS")
        if reconstruct and path in SOURCE_SCOPE:
            _reconstruct(path, raw)
        physical[path] = identity
    _need(len({value[:2] for value in physical.values()}) == len(physical), "PHYSICAL_ALIAS")
    for module, path, expected in _PROVIDERS:
        loaded = Path(module.__file__).absolute()
        _need(loaded == loaded.resolve(strict=True), "PROVIDER_ORIGIN")
        running = carry._read_review_regular(loaded, root=loaded.parent, limit=8 * 1024 * 1024)
        _need(_digest(running) == expected, "PROVIDER_DIGEST_DIFFERS")
    return physical


def _review_digest():
    # Both exact endpoints bind the same historical/current transformation.
    # Keeping this commitment invariant permits the existing after-replacement
    # journal protocol to compare fresh CURRENT and retained PREPARED proofs.
    return carry.value_digest({
        "operation": GIT_CLEAN_TRANSPORT_OPERATION,
        "registry_endpoints": [_BEFORE, _AFTER],
        "historical_stage": SOURCE_STAGE_DIGEST,
        "historical_projection": HISTORICAL_PROOF_DIGEST,
        "sources": SOURCE_SCOPE,
        "exclusions": EXCLUDED_SCOPE,
        "ledger": _LEDGER,
        "providers": {path: pin for _, path, pin in _PROVIDERS},
        "selected_vector": SELECTED_VECTOR_DIGEST,
        "excluded_vector": EXCLUDED_VECTOR_DIGEST,
        "profile": SEMANTIC_PROFILE_DIGEST,
        "protected_pending": PROTECTED_PENDING,
    })


def _select_context(document, rows, profile, *, current):
    _need(profile["schema_version"] == carry.SCHEMA
          and profile["digest"] == SEMANTIC_PROFILE_DIGEST, "PROFILE_IDENTITY")
    baseline = carry.baseline_profile(profile)
    recorded = carry._recorded(baseline)
    pending = set(map(tuple, carry._unpack(profile["pending"])))
    _need(len(recorded) == 57325 and len(pending) == 2812 and not recorded & pending
          and set(PROTECTED_PENDING) <= pending, "PROFILE_PLACEMENT")
    semantic = {
        p: (kind, pin) for p, kind, pin, _ in (line.split("\t") for line in baseline["records"])
        if p in SOURCE_SCOPE
    }
    _need(semantic == {p: ("python-location-free-ast", item[2]) for p, item in SOURCE_SCOPE.items()},
          "BASELINE_IDENTITY")
    selected, exclusions = {}, {}
    for row in rows:
        for field, scope in _ANSWER_FIELDS:
            for answer_id, answer in row[field].items():
                for reference in answer["evidence"]:
                    path = reference["path"]
                    if path not in SOURCE_SCOPE and path not in EXCLUDED_SCOPE:
                        continue
                    key = (path, row["object_id"], scope, answer_id)
                    target = selected if path in SOURCE_SCOPE else exclusions
                    endpoints = SOURCE_SCOPE[path] if path in SOURCE_SCOPE else EXCLUDED_SCOPE[path]
                    prior, successor = endpoints[:2]
                    pinned = successor if current and path in SOURCE_SCOPE else prior
                    _need(key not in target, "DUPLICATE_REFERENCE")
                    _need(reference["sha256"] == pinned, "REFERENCE_ENDPOINT")
                    _need(key in recorded or key in pending, "REFERENCE_PLACEMENT")
                    placement = "recorded" if key in recorded else "pending"
                    target[key] = (placement, prior, successor)
    for expected, refs, counts in (
        (SELECTED_VECTOR_DIGEST, selected, {"recorded": 415, "pending": 368}),
        (EXCLUDED_VECTOR_DIGEST, exclusions, {"recorded": 14, "pending": 44}),
    ):
        _need(Counter(ref[0] for ref in refs.values()) == counts
              and carry.value_digest([[list(key), *ref] for key, ref in sorted(refs.items())]) == expected,
              "REFERENCE_SCOPE")
    for update in document["representation_updates"]:
        _need(all(ref["path"] not in SOURCE_SCOPE for ref in update["evidence"]), "REPRESENTATION_EVIDENCE")
    return {
        "document": document, "rows": rows, "profile": profile,
        "baseline": baseline, "recorded": recorded, "coordinates": set(selected),
        "state": "current" if current else "old",
    }, semantic


def capture_git_clean_transport(root, before, *, allowed_after=None):
    """Capture exact current source, then derive the one allowed transition."""
    root = Path(root).resolve(strict=True)
    _need(type(before) is bytes and len(before) <= tier_zero_manifest.MAX_PACKAGE_MANIFEST_BYTES,
          "REGISTRY_TYPE")
    before_digest = _digest(before)
    _need(before_digest in {_BEFORE, _AFTER}, "REGISTRY_ENDPOINT")
    live, target = _bound_read(root, "objects.vstd")
    _need(live == before or (
        before_digest == _BEFORE and type(allowed_after) is bytes and live == allowed_after
        and _digest(allowed_after) == _AFTER
    ), "PHYSICAL_REGISTRY_ENDPOINT")
    physical = _capture_sources(root, reconstruct=True)
    document, rows, profile = carry._review_parts(before)
    current = before_digest == _AFTER
    context, semantic = _select_context(document, rows, profile, current=current)
    after, state = carry._transport_byte_exact_rederivation(
        before, context, {p: v[:2] for p, v in SOURCE_SCOPE.items()}, set(SOURCE_SCOPE),
        error_prefix=_PREFIX, semantic_identities=semantic,
    )
    count = 0 if current else 783
    _need(_digest(after) == _AFTER and (not current or after == before), "AFTER_ENDPOINT")
    _need(state["status"] == state["generation_freshness"] == "UNKNOWN"
          and state["rebound_reference_count"] == count
          and state["promoted_association_count"] == 0, "RESULT_SCOPE")
    _need(_capture_sources(root, reconstruct=False) == physical
          and _bound_read(root, "objects.vstd") == (live, target), "CONCURRENT_CHANGE")
    return Capture(before_digest, _review_digest(), after, count)


def git_clean_transport_document(before, captured):
    """Return the exact scoped candidate and its deliberately limited result."""
    _need(type(captured) is Capture and captured.before_digest == _digest(before)
          and captured.before_digest in {_BEFORE, _AFTER}
          and captured.review_digest == _review_digest() and _digest(captured.after) == _AFTER
          and captured.rebound_reference_count == (0 if captured.before_digest == _AFTER else 783),
          "CAPTURE_INVALID")
    return captured.after, {
        "status": "UNKNOWN", "generation_freshness": "UNKNOWN", "historical_equivalence": "UNKNOWN",
        "rebound_reference_count": captured.rebound_reference_count, "promoted_association_count": 0,
    }


def require_git_clean_transport_transition(root, before, after, *, expected_review_digest):
    """Recapture the physical source and verify the precise journal transition."""
    captured = capture_git_clean_transport(root, before, allowed_after=after)
    expected, _ = git_clean_transport_document(before, captured)
    _need(expected == after and captured.review_digest == expected_review_digest, "TRANSITION_DIFFERS")

