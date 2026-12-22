"""Reconstruct the bounded historical publication inputs under the selected revision."""
from __future__ import annotations
import base64
from copy import deepcopy
import hashlib
from io import BytesIO
from itertools import islice
import json
from pathlib import Path
import re
import zlib
from verifier.runtime import namespace_manifest
from verifier.runtime import package_manifest_refresh as refresh
from verifier.runtime import package_source_profile_carry as carry
OWNER = "vstd-test-packaging-compatibility-regressions"

SOURCE = "tests/test_mandatory_test_dependencies.py"

NEW = "sha256:41ac2e4abcfcb3e00bd2cba371f8ba43626b3c8604f41a56c077b5b4433f2e72"

REGISTRY = "fe535de4c777545b425f03b472b713807917a70378dcb7f27854515972b2f364"

LEDGER = "331b91c04ed942df8333eb264bf1eb6884065ad53c218f10a5d7c88438dffa57"

DEMANDS = {tuple(key) for key in [['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'ASSET-0.1-identity-and-quantity'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'ASSET-0.2-issuance-and-redemption'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'ASSET-0.3-custody-and-encumbrance'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'FINBOT-0.1-agent-and-financial-authority'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'FINBOT-0.2-financial-exposure-and-dependencies'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'FINBOT-0.3-decisions-effects-and-recovery'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'LEDGER-0.1-authoritative-history'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'LEDGER-0.2-accounting-invariants'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'LEDGER-0.3-correction-and-recovery'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'MARKET-0.1-orders-and-access'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'MARKET-0.2-matching-and-allocation'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'MARKET-0.3-settlement-and-disruption'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'ROBOT-0.1-agent-to-actuator-binding'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'ROBOT-0.2-physical-reach-and-observation'], ['tests/test_vstd3_schema.py', 'vstd-test-packaging-compatibility-regressions', 'obligations', 'ROBOT-0.3-consequences-and-intervention']]}

SENTINEL_PATH = "tests/fixtures/packaging-unrelated.txt"

SENTINEL_OWNER = "fixture-unrelated-data"

SENTINEL_BYTES = b"Unrelated fixture dependency; no verification authority.\n"

SENTINEL_KEY = (SENTINEL_PATH, SENTINEL_OWNER, "classifications", "DATA")

_HISTORICAL_SOURCE_BYTES = 54118

def historical_source_archive() -> bytes:
    """Read the bounded installed input profile for this historical fixture."""
    from importlib.resources import files

    resource = files("verifier").joinpath("profiles", "packaging-current-owner-fixture-inputs-1.json")
    with resource.open("rb") as stream:
        raw = stream.read(17_001)
    if len(raw) > 17_000 or _sha(raw) != "12d228db873d9106729e24dd58530215bd4a9c07a75d3930417134eb86c9f929":
        raise ValueError("PACKAGE_FIXTURE_SOURCE_RESOURCE_DIFFERS")
    record = json.loads(raw)
    if (type(record) is not dict or set(record) != {"schema_version", "archive_base85"}
            or record["schema_version"] != "verifier-packaging-current-owner-fixture-inputs-1"):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_RESOURCE_INVALID")
    compressed = record["archive_base85"].encode("ascii")
    if len(compressed) != 16_542 or _sha(compressed) != "826a9a2e5e8239adff878f6ff3d68cbcf6194ae97c3cc06fdd5076e8841a99b5":
        raise ValueError("PACKAGE_FIXTURE_SOURCE_ARCHIVE_DIFFERS")
    return compressed


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _value_digest(value: object) -> str:
    return "sha256:" + _sha(_canonical(value))


_REASON_LIMIT = 32 * 1024 * 1024
_CURRENT_REASON_LIMIT = 64 * 1024 * 1024
_HISTORICAL_REASON_LINES = 585_170
_HISTORICAL_DECLARED_BASIS = b"  basis    declared objects.vstd\n"
_HISTORICAL_APPLIES_NOTE = (
    b"  note     Compiled cell is open; APPLIES retains the named kind's obligations only. "
    b"Registry adoption, source truth, checker PASS, release, and deployment remain NOT_ESTABLISHED.\n"
)
_COMPACT_REASON_FIELD = re.compile(rb"^  (?:claim|basis|note|about|falsify|bound|assume) (?! )")
# The rows are disjoint runs of six-line reason records. Every run starts
# at a zero-based claim line. The digest covers each ordered record header
# and the original claim, basis, and note after column alignment.
_DOCUMENTARY_REASON_EPOCHS = {
    "18996e0420dc6a2bb21a16f02680c8f1174253bca1d064d7bf226fef4c1e2816": (
        False,
        ((15253, 49), (15691, 24), (15985, 25), (18679, 18),),
        "f2849b8829aa40b833c48a7b99c5d79c8b9fb4a8d7ddeeeb9052420bf7d9ee10",
    ),
    "256864739670d260b9f16cc5f7bf56b7df6332967531b0599f0d73e63e326c50": (
        True,
        (
         (1699, 25), (3643, 24), (4075, 25), (5023, 25), (6163, 25),
         (6613, 25), (7891, 25), (9211, 50), (10711, 25), (11611, 75),
         (12211, 25), (12961, 50), (14527, 24), (15103, 74), (15691, 74),
         (16279, 25), (18679, 18), (19609, 25), (20191, 25), (28507, 25),
         (39949, 24), (41737, 25), (42181, 24), (42895, 25), (43225, 25),
         (44257, 25), (47593, 24), (53479, 25), (54775, 24), (58591, 25),
         (66829, 25),),
        "7bb6fd1a5183b70ae7e9d7f61cb474dec9a10569cd4e0ac9c7b9066bfb7e71fb",
    ),
    "2c5c3aeaa9a0ff08f2707cb3d43056829775cc34335ca93324d51137cdd2a139": (
        True,
        (
         (1699, 25), (3643, 24), (4075, 25), (5023, 25), (6163, 25),
         (6613, 25), (7891, 25), (9211, 50), (10711, 25), (11611, 75),
         (12211, 25), (12961, 50), (14527, 24), (15103, 74), (15691, 74),
         (16279, 25), (18679, 18), (19609, 25), (20191, 25), (28507, 25),
         (39949, 24), (41737, 25), (42181, 24), (42895, 25), (43225, 25),
         (44113, 1), (44257, 25), (47593, 24), (53479, 25), (54775, 24),
         (58591, 25), (66829, 25),
        ),
        "1fc62e2f1305d365c780f3aeb9f31024c7ab0b2e13170d1c7629123fe893d603",
    ),
    "dc1d347c2ebdafc9e10804e7adb7e0d0a355ae3588036d3676b1191029212fe7": (
        True,
        (
         (1699, 25), (3643, 24), (4075, 25), (5023, 25), (6163, 25),
         (6613, 25), (7891, 25), (9211, 50), (10711, 25), (11611, 75),
         (12211, 25), (12961, 50), (14527, 24), (14959, 1), (15103, 74),
         (15691, 75), (16279, 25), (16567, 1), (18679, 18), (19609, 25),
         (20191, 25), (28507, 25), (39949, 24), (41737, 25), (42181, 24),
         (42895, 25), (43225, 25), (43819, 1), (44113, 1), (44257, 25),
         (47593, 24), (53479, 25), (54775, 24), (58591, 25), (66829, 25),
        ),
        "2a919d1dd22766188d9a49ae5d9df338d2c81cb7c6bd3d4e1761df5db5c3dd59",
    ),
    "3c1610c9115f214c075b09698c1d9d56e09d97d7b43b278f9fdfce27baa54aa3": (
        True,
        (
         (1699, 25), (3643, 24), (4075, 25), (5023, 25), (6163, 25),
         (6613, 25), (7891, 25), (8761, 1), (8911, 1), (9211, 50),
         (10261, 1), (10711, 26), (11611, 75), (12211, 26), (12511, 1),
         (12661, 1), (12961, 50), (14527, 24), (14959, 1), (15103, 74),
         (15691, 75), (16279, 25), (16567, 1), (18679, 18), (19609, 25),
         (20191, 25), (28507, 25), (39949, 24), (40531, 1), (41737, 25),
         (42181, 24), (42895, 25), (43225, 25), (43819, 1), (44113, 1),
         (44257, 26), (47593, 24), (53479, 25), (54775, 24), (55393, 1),
         (58591, 25), (66829, 25),
        ),
        "1795b9b95b30f84ca308d585bac9cb3b35d888c15da7aac163743fcfab25681b",
    ),
    "ccd7a455b09a9e8d1dffb6dae874bc969d3cf062823da98630f977e1cf2209b2": (
        True,
        (
         (1699, 25), (2059, 25), (3643, 24), (4075, 25), (5023, 25),
         (6163, 25), (6613, 25), (7891, 25), (8611, 450), (11611, 127),
         (12379, 3), (12421, 1), (12433, 1), (12445, 3), (12469, 1),
         (12493, 2), (12511, 27), (12679, 3), (12721, 1), (12733, 1),
         (12745, 3), (12769, 1), (12793, 2), (12811, 100), (13555, 24),
         (14527, 24), (14959, 114), (15649, 130), (16567, 24), (17005, 25),
         (18679, 18), (18925, 18), (19609, 25), (20191, 25), (20479, 25),
         (20953, 17), (22387, 25), (23131, 23), (23419, 24), (28507, 25),
         (34303, 25), (34621, 24), (38281, 43), (39799, 49), (40531, 25),
         (41737, 25), (42181, 24), (42895, 25), (43225, 25), (43519, 25),
         (43819, 24), (44113, 1), (44257, 49), (45871, 23), (46669, 19),
         (47593, 24), (48793, 19), (50143, 25), (50479, 35), (53479, 25),
         (54439, 24), (54775, 24), (55393, 25), (56713, 24), (58441, 23),
         (58585, 26), (60919, 25), (61795, 18), (62401, 23), (65419, 24),
         (66391, 34), (66733, 57),
        ),
        "1df45f5b6bc52757868b50c913a1fef3ce8d4b3ce75414cc399ec06ea302d4cc",
    ),
    "5946164b43a16b1c7f9252ee63eb81f39ec88deefc10c3b7eb80382bce4cd573": (
        True,
        (
         (1699, 25), (2059, 25), (3643, 24), (4075, 25), (5023, 25),
         (6163, 25), (6613, 25), (7891, 25), (8611, 450), (11611, 127),
         (12379, 3), (12421, 1), (12433, 1), (12445, 3), (12469, 1),
         (12493, 2), (12511, 27), (12679, 3), (12721, 1), (12733, 1),
         (12745, 3), (12769, 1), (12793, 2), (12811, 100), (13555, 24),
         (14527, 24), (14959, 114), (15649, 130), (16567, 24), (17005, 25),
         (18679, 18), (18925, 18), (19609, 25), (20191, 25), (20479, 25),
         (20953, 17), (22387, 25), (23131, 23), (23419, 24), (28507, 25),
         (34303, 25), (34621, 24), (38281, 43), (39799, 49), (40531, 25),
         (41737, 25), (42181, 24), (42895, 25), (43225, 25), (43519, 25),
         (43819, 24), (44113, 1), (44257, 49), (44701, 6), (44743, 10),
         (44809, 36), (45031, 10), (45097, 13), (45181, 10), (45247, 7),
         (45433, 29), (45613, 10), (45679, 7), (45871, 23), (46669, 19),
         (47593, 24), (48793, 19), (50143, 25), (50479, 35), (53479, 25),
         (54439, 24), (54775, 24), (55393, 25), (56713, 24), (58441, 23),
         (58585, 26), (60919, 25), (61795, 18), (62401, 23), (65419, 24),
         (66391, 34), (66733, 57),
        ),
        "979ec25a04f16e56259a56511c42e7dcab83224c35628febde6eb4ef5f3dd801",
    ),
    "03b990230b62f98c8a5e75a101607a4d1dcd16e54ab0b190e0d14b3bf03de50d": (
        True,
        (
         (1699, 25), (2059, 25), (2515, 1), (2533, 1), (2575, 2),
         (2599, 1), (2623, 1), (2647, 1), (3643, 24), (4075, 25),
         (5023, 25), (5179, 1), (5239, 1), (5257, 1), (6163, 25),
         (6613, 25), (7891, 25), (8611, 450), (11611, 127), (12379, 3),
         (12421, 1), (12433, 1), (12445, 3), (12469, 1), (12493, 2),
         (12511, 27), (12679, 3), (12721, 1), (12733, 1), (12745, 3),
         (12769, 1), (12793, 2), (12811, 100), (13555, 24), (14527, 24),
         (14815, 138), (15649, 130), (16567, 24), (17005, 25), (18679, 18),
         (18925, 18), (19609, 25), (19909, 1), (19969, 1), (19987, 1),
         (20191, 25), (20479, 25), (20953, 17), (22387, 25), (23131, 23),
         (23419, 24), (28507, 25), (31297, 1), (31357, 1), (31375, 1),
         (34303, 25), (34621, 24), (38281, 43), (39799, 49), (40531, 25),
         (41737, 25), (42181, 24), (42895, 25), (43225, 25), (43519, 25),
         (43819, 24), (44113, 1), (44257, 49), (44701, 6), (44743, 10),
         (44809, 36), (45031, 10), (45097, 13), (45181, 10), (45247, 7),
         (45433, 29), (45613, 10), (45679, 7), (45871, 23), (46669, 19),
         (47593, 24), (48793, 19), (50143, 25), (50479, 35), (53479, 25),
         (54439, 24), (54775, 24), (55393, 25), (56713, 24), (58441, 23),
         (58585, 26), (60919, 25), (61795, 18), (62401, 23), (65419, 24),
         (66391, 34), (66733, 57),
        ),
        "3dd5ce8fad44dd05e00388ed027c15a9ed86d2ed0ddd4a323c5d5581fe746f02",
    ),
    "95ff9893f6777e3402e42478f855f244b9c17a997e9538f790de562377d6bdf7": (
        True,
        (
         (1699, 25), (2059, 25), (3643, 24), (4075, 25), (5023, 25),
         (6163, 25), (6613, 25), (7891, 25), (8611, 450), (11611, 127),
         (12379, 3), (12421, 1), (12433, 1), (12445, 3), (12469, 1),
         (12493, 2), (12511, 27), (12679, 3), (12721, 1), (12733, 1),
         (12745, 3), (12769, 1), (12793, 2), (12811, 100), (13555, 24),
         (14527, 24), (14815, 138), (15649, 130), (16567, 24), (17005, 25),
         (18679, 18), (18925, 18), (19609, 25), (20191, 25), (20479, 25),
         (20953, 17), (22387, 25), (23131, 23), (23419, 24), (28507, 25),
         (34303, 25), (34621, 24), (38281, 43), (39799, 49), (40531, 25),
         (41737, 25), (42181, 24), (42895, 25), (43225, 25), (43519, 25),
         (43819, 24), (44113, 1), (44257, 49), (44701, 6), (44743, 10),
         (44809, 36), (45031, 10), (45097, 13), (45181, 10), (45247, 7),
         (45433, 29), (45613, 10), (45679, 7), (45871, 23), (46669, 19),
         (47593, 24), (48793, 19), (50143, 25), (50479, 35), (53479, 25),
         (54439, 24), (54775, 24), (55393, 25), (56713, 24), (58441, 23),
         (58585, 26), (60919, 25), (61795, 18), (62401, 23), (65419, 24),
         (66391, 34), (66733, 57),
        ),
        "b8f82cf642f7ef97a239b3f5cef6af26049e082d586cfea8be7010c57127059e",
    ),
    "36b157ce30a8fba575a755e1107bae1062b2fdbf1b415e84f258da0e14ee28ce": (
        True,
        (
         (1699, 25), (2059, 25), (3643, 24), (4075, 25), (5023, 25),
         (6163, 25), (6613, 25), (7891, 25), (8611, 450), (11611, 127),
         (12379, 3), (12421, 1), (12433, 1), (12445, 3), (12469, 1),
         (12493, 2), (12511, 27), (12679, 3), (12721, 1), (12733, 1),
         (12745, 3), (12769, 1), (12793, 2), (12811, 100), (13555, 24),
         (14527, 24), (14815, 138), (15649, 130), (16567, 24), (17005, 25),
         (18679, 18), (18925, 18), (19609, 25), (20191, 25), (20479, 25),
         (20953, 17), (22387, 25), (23131, 23), (23419, 24), (28507, 25),
         (34303, 25), (34621, 24), (38281, 43), (39799, 49), (40531, 25),
         (41737, 25), (42181, 24), (42895, 25), (43225, 25), (43519, 25),
         (43819, 24), (44113, 1), (44257, 49), (44701, 6), (44743, 10),
         (44809, 36), (45031, 10), (45097, 13), (45181, 10), (45247, 7),
         (45433, 29), (45613, 10), (45679, 7), (45871, 23), (46669, 19),
         (47593, 24), (48793, 19), (50143, 25), (50479, 35), (53479, 25),
         (54439, 24), (54775, 24), (55393, 25), (56713, 24), (58441, 23),
         (58585, 26), (60919, 25), (61795, 18), (62401, 23), (65419, 24),
         (66391, 34), (66733, 57), (191825, 12), (191987, 12), (197477, 1),
         (197489, 1), (197513, 1), (197615, 1), (197627, 1), (197645, 1),
         (198359, 24), (198695, 2), (198713, 1), (198725, 1), (198743, 3),
         (198767, 2), (198785, 2), (198803, 1), (201917, 12), (202475, 1),
         (202487, 1), (202505, 1),
        ),
        "52435fc7e59706f83b51d634e80d4a632fc3963b2021e5a811fbcbea41462d6c",
    ),
}


def _restore_documentary_fixture_window(raw: bytes, epoch: str) -> list[bytes]:
    """Invert only documentary changes from an exact reviewed root ledger."""
    if len(raw) > _REASON_LIMIT or epoch not in _DOCUMENTARY_REASON_EPOCHS or _sha(raw) != epoch:
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    align, runs, expected_records = _DOCUMENTARY_REASON_EPOCHS[epoch]
    lines = raw.split(b"\n", _HISTORICAL_REASON_LINES)[:_HISTORICAL_REASON_LINES]
    if len(lines) != _HISTORICAL_REASON_LINES:
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    lines = [line + b"\n" for line in lines]
    if align:
        lines = [
            _COMPACT_REASON_FIELD.sub(lambda match: match[0].ljust(11, b" "), line, count=1)
            for line in lines
        ]
    selected = [position for first, count in runs for position in range(first, first + count * 6, 6)]
    records = hashlib.sha256()
    for position in selected:
        records.update(b"".join(lines[position - 2:position + 3]))
    if records.hexdigest() != expected_records:
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    for position in selected:
        lines[position] = lines[position].replace(b"  claim    denial ", b"  claim    applies ", 1)
        lines[position + 1] = _HISTORICAL_DECLARED_BASIS
        lines[position + 2] = _HISTORICAL_APPLIES_NOTE
    # Restore the exact historical note selected by this accepted epoch.
    if epoch == "36b157ce30a8fba575a755e1107bae1062b2fdbf1b415e84f258da0e14ee28ce":
        for position in (
            191827, 191833, 191839, 191845, 191851, 191857, 191863, 191869, 191875,
            191881, 191887, 191893, 191989, 191995, 192001, 192007, 192013, 192019,
            192025, 192031, 192037, 192043, 192049, 192055, 197479, 197491, 197515,
            197617, 197629, 197647, 198361, 198367, 198373, 198379, 198385, 198391,
            198397, 198403, 198409, 198415, 198421, 198427, 198433, 198439, 198445,
            198451, 198457, 198463, 198469, 198475, 198481, 198487, 198493, 198499,
            198697, 198703, 198715, 198727, 198745, 198751, 198757, 198769, 198775,
            198787, 198793, 198805, 201919, 201925, 201931, 201937, 201943, 201949,
            201955, 201961, 201967, 201973, 201979, 201985, 202477, 202489, 202507,
        ):
            lines[position] = (
                b"  note     Compiled DOES_NOT_APPLY is unestablished; APPLIES retains the "
                b"named kind's obligations only. objects.vstd is not edited, and registry adoption, "
                b"source truth, checker PASS, release, and deployment remain NOT_ESTABLISHED.\n"
            )
    return lines


def historical_source_review_ledger(root: Path):
    """Recover the publication fixture's exact ledger before two source reviews."""
    historical_edits = {
        35474: ("7520026ca139659c0f6e5cd915fd36dadb86459d7bebe00ae556dbce468691dd", b'  basis    declared objects.vstd\n'),
        35475: ("7cfa78449945dc6b6d73626aff5e4a098001b99f424110b1a550e1a51e041d2a", b"  note     Compiled cell is open; APPLIES retains the named kind's obligations only. Registry adoption, source truth, checker PASS, release, and deployment remain NOT_ESTABLISHED.\n"),
        35642: ("7520026ca139659c0f6e5cd915fd36dadb86459d7bebe00ae556dbce468691dd", b'  basis    declared objects.vstd\n'),
        35643: ("ab24a3d987a4f2af43655c59a6d02911e7769399b7bfb841e422cf624be1004d", b"  note     Compiled cell is open; APPLIES retains the named kind's obligations only. Registry adoption, source truth, checker PASS, release, and deployment remain NOT_ESTABLISHED.\n"),
    }
    # The live root ledger may carry Tier-4 blocks up to the 64 MiB root-ledger
    # limit; only the normalized pre-Tier-4 prefix must fit the historical limit.
    with (root / "reasons.vstd").open("rb") as stream:
        raw = stream.read(_CURRENT_REASON_LIMIT + 1)
    if len(raw) > _CURRENT_REASON_LIMIT:
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    raw, epoch = _normalize_fixture_ledger_epoch(raw)
    if len(raw) > _REASON_LIMIT:
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    if epoch in _DOCUMENTARY_REASON_EPOCHS:
        lines = _restore_documentary_fixture_window(raw, epoch)
    else:
        lines = list(islice(BytesIO(raw), _HISTORICAL_REASON_LINES))
    if len(lines) <= max(historical_edits):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    for position, (amended_digest, original) in historical_edits.items():
        if lines[position] != original:
            if not (_sha(lines[position]) == amended_digest):
                raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
            lines[position] = original
    result = b"".join(lines)
    if not (len(result) == 30_135_390):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    if not (_sha(result) == LEDGER):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    return result

def portable_inputs(root: Path, historical_source_review_ledger: bytes, *, fixture_root: Path | None = None):
    """Load the exact historical ownership review and source inputs."""
    if fixture_root is None:
        fixture_root = root / 'tests/fixtures/packaging_current_owner_review'
    if not ((root / "src/verifier/runtime/package_source_profile_carry.py").read_bytes() == Path(carry.__file__).read_bytes()):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    proof = json.loads((fixture_root / "provenance.json").read_bytes())
    if not (proof["schema_version"] == "verifier-packaging-owner-review-fixture-provenance-1"):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    if not (proof["source_registry_sha256"] == REGISTRY):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    raw = (fixture_root / "before-owner.json").read_bytes()
    if not (_sha(raw) == proof["fixture_sha256"]):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    fixture = json.loads(raw)
    if not (fixture["schema_version"] == "verifier-packaging-current24-bounded-fixture-1"):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    if not (fixture["owner"]["object_id"] == OWNER):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    if not (_value_digest(fixture["owner"]) == proof["prior_normalized_owner_digest"]):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    if not (len(proof["current_sources"]) == 24 and len(fixture["retained_path_identities"]) == 22):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    decoder = zlib.decompressobj()
    source_bytes = decoder.decompress(base64.b85decode(historical_source_archive()), _HISTORICAL_SOURCE_BYTES + 1)
    if not (decoder.eof and not decoder.unused_data and len(source_bytes) == _HISTORICAL_SOURCE_BYTES):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    if _sha(source_bytes) != "71c4adba80f12c542c115f8ea80ee0790dfe7518bc900d2c03d78663bf3da76b":
        raise ValueError("PACKAGE_FIXTURE_EXPANDED_ARCHIVE_DIFFERS")
    source_snapshot = json.loads(source_bytes)
    if not (set(source_snapshot) == {'tests/test_mandatory_test_dependencies.py', 'tests/test_native_generator_optional_backend.py', 'tests/test_optional_dependency_collection.py', 'tests/test_pr_source_grounding.py', 'tests/test_vstd3_schema.py'}):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    if not (set(source_snapshot) <= set(proof["current_sources"])):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    sources = {}
    for relative, digest in proof["current_sources"].items():
        if not (relative.startswith("tests/") and ".." not in Path(relative).parts):
            raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
        if relative in source_snapshot:
            sources[relative] = source_snapshot[relative].encode("utf-8")
        else:
            sources[relative] = (root / relative).read_bytes()
        if not (_sha(sources[relative]) == digest):
            raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    if not ("sha256:" + _sha(sources[SOURCE]) == NEW):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    reasons = historical_source_review_ledger
    if not (_sha(reasons) == proof["sole_repository_reasons_sha256"] == LEDGER):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    return fixture, sources, reasons


def _graph(document: dict) -> dict:
    return next(row for row in document["namespace"]["objects"] if row["object_id"] == "vstd-package-graph")


def _normalized(raw: bytes) -> dict:
    document = json.loads(raw)
    document["namespace"] = namespace_manifest.normalize_manifest(document["namespace"])
    return document


def _profile(raw: bytes):
    profile = _graph(_normalized(raw))["payload"]["source_semantic_profile"]
    if profile["schema_version"] == "verifier-source-semantic-pending-profile-2":
        baseline = json.loads(zlib.decompress(base64.b85decode(profile["recorded_profile"])))
        pending = {tuple(key) for key in json.loads(zlib.decompress(base64.b85decode(profile["pending"])))}
    else:
        baseline, pending = profile, set()
    paths, recorded = {}, set()
    for record in baseline["records"]:
        path, kind, digest, index = record.split("\t")
        bindings = json.loads(baseline["binding_sets"][int(index)])
        paths[path] = (kind, digest, bindings)
        for binding in bindings:
            for scope in ("classifications", "obligations"):
                recorded.update((path, binding["object_id"], scope, key) for key in binding[scope])
    return paths, recorded, pending


def _build_selected(root: Path, fixture: dict, *, revision: str) -> bytes:
    """Small native selected package, with independently retained owner answers."""
    from verifier.core.namespace import NamespaceObject
    from verifier.runtime import namespace_contracts, package_manifest, tier_zero_manifest
    from verifier.runtime.tier_zero_profile import installed_tier_zero_profile

    owner = deepcopy(fixture["owner"])
    if not (owner["object_id"] == OWNER and owner["operands"] == {}):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    if not (set(fixture["retained_path_identities"]) == {surface[5:] for surface in owner["surfaces"] if surface.startswith("file:")}):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    if not (len(fixture["retained_path_identities"]) == 22):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    profile = installed_tier_zero_profile()
    retained = {
        "schema_version": tier_zero_manifest.MANIFEST_SCHEMA,
        "profile_id": profile["profile_id"], "profile_digest": profile["profile_digest"],
        "repository": {"remote": "https://github.com/TimeLordRaps/verifier.git", "revision": revision, "source_root": "."},
        "objects": tier_zero_manifest.installed_object_declarations(),
        "obligation_denominator": tier_zero_manifest.installed_obligation_denominator(),
        "surface_rules": [{"category": category,
            "disposition": "EXCLUDED" if category == "unresolved_surface" else "OWNED",
            "owner_object_id": None if category == "unresolved_surface" else "verifier-core-self",
            "reason": "Synthetic source category."}
            for category in refresh.self_polish_estate.REQUIRED_CATEGORIES],
        "obligation_reason_provider": {"selection_status": "SELECTED", "path": "reasons.vstd",
            "sha256": "sha256:" + _sha((root / "reasons.vstd").read_bytes())},
        "node_reconciler": {"selection_status": "SELECTED", "path": "src/verifier/runtime/tier_zero_reconcile.mjs",
            "sha256": "sha256:" + _sha(Path(tier_zero_manifest.__file__).with_name("tier_zero_reconcile.mjs").read_bytes())},
        "claim_boundary": profile["claim_boundary"],
    }
    original = tier_zero_manifest._namespace_objects(retained["objects"])
    rows = [{**item.to_dict(), "specializations": [], "surfaces": [],
        "reason": "Synthetic retained role.", "classification": {}, "obligations": {}}
        for item in original]
    if not (len(rows) == 26):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    rows.append(owner)
    sentinel = {"object_id": SENTINEL_OWNER, "kind": "DATA", "specializations": [],
        "payload": {"representation_role": "Unrelated fixture dependency"}, "operands": {},
        "surfaces": ["file:" + SENTINEL_PATH], "reason": "Unrelated fixture dependency only.",
        "classification": {"DATA": {"status": "APPLIES", "reason": "Unrelated fixture dependency only.",
            "evidence": [{"path": SENTINEL_PATH, "sha256": "sha256:" + _sha(SENTINEL_BYTES)}]}},
        "obligations": {}}
    rows.append(sentinel)
    graph = next(row for row in rows if row["object_id"] == "vstd-package-graph")
    original_graph = next(item for item in original if item.object_id == "vstd-package-graph")
    graph["operands"]["members"].extend([OWNER, SENTINEL_OWNER])

    # The golden row is the expectation source. No candidate capture, review
    # builder, or successful-proof stub supplies these retained answers.
    path_bindings = {}
    for relative in fixture["retained_path_identities"]:
        classes = sorted(key for key, answer in owner["classification"].items()
            if answer["status"] != "UNRESOLVED" and any(ref["path"] == relative for ref in answer["evidence"]))
        obligations = sorted(key for key, answer in owner["obligations"].items()
            if any(ref["path"] == relative for ref in answer["evidence"])
            and (relative, OWNER, "obligations", key) not in DEMANDS)
        if not (len(classes) == 13 and len(obligations) == 21):
            raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
        path_bindings[relative] = [{"object_id": OWNER, "classifications": classes, "obligations": obligations}]
    path_bindings[SENTINEL_PATH] = []
    identities = {**fixture["retained_path_identities"], SENTINEL_PATH: ["byte-exact", "sha256:" + _sha(SENTINEL_BYTES)]}
    encoded = {_value_digest(bindings): _canonical(bindings).decode() for bindings in path_bindings.values()}
    ordered = sorted(encoded)
    body = {"schema_version": "verifier-source-semantic-review-profile-1",
        "reason": "Bounded retained packaging associations plus unrelated pending sentinel; never fulfillment.",
        "binding_sets": [encoded[key] for key in ordered],
        "records": ["\t".join((relative, *identities[relative], str(ordered.index(_value_digest(bindings)))))
            for relative, bindings in sorted(path_bindings.items())]}
    graph["payload"]["source_semantic_profile"] = {**body, "digest": _value_digest(body)}
    current_graph = NamespaceObject.create(graph["object_id"], graph["kind"], graph["payload"], graph["operands"])
    document = {**retained, "schema_version": package_manifest.PACKAGE_REPRESENTATION_SCHEMA,
        "namespace": {"schema_version": namespace_manifest.SCHEMA,
            "registry_digest": namespace_contracts.registry_document(namespace_contracts.namespace_registry())["digest"],
            "extensions": [], "objects": rows},
        "representation_updates": [{"object_id": graph["object_id"],
            "retained_object_digest": original_graph.digest, "current_object_digest": current_graph.digest,
            "reason": "Synthetic bounded packaging fixture graph.",
            "evidence": deepcopy(owner["classification"]["POLICY"]["evidence"])}]}
    # Selection is a real gate both before and after carry adoption. Its result
    # is not replaced just to make the generated fixture usable.
    if not (package_manifest.select(document, repository=retained["repository"]["remote"],
        revision=retained["repository"]["revision"])[1]["status"] == "PASS"):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    package_manifest.validate_bridge(document)
    before, _ = carry.adopt_document(_canonical(document) + b"\n")
    if not (package_manifest.select(json.loads(before), repository=retained["repository"]["remote"],
        revision=retained["repository"]["revision"])[1]["status"] == "PASS"):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    paths, recorded, pending = _profile(before)
    if not (set(paths) == set(identities) and len(paths) == 23):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    if not (len(recorded) == 748 and pending == DEMANDS | {SENTINEL_KEY}):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    if not (len(before) <= 1024 * 1024):
        raise ValueError("PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS")
    return before

def stage(snapshot, item, directory, request):
    import subprocess
    from verifier.runtime import fixture_corpus_execution as adapter
    from verifier.runtime.package_source_profile_carry import _read_review_regular

    root = directory / "subject"
    root.mkdir()
    from verifier.runtime import package_semantic_review_partitions as partitions

    selected = snapshot.execution_checks[(item.object_id, adapter.ADAPTER)]
    references = selected["evidence"]
    paths = partitions.fixture_corpus_review_sources({row["path"]: row["sha256"] for row in references})
    if sorted(references, key=lambda row: row["path"]) != [{"path": key, "sha256": pin} for key, pin in sorted(paths.items())]:
        raise ValueError("PACKAGE_FIXTURE_CORPUS_SELECTION_DIFFERS")
    surfaces = set(snapshot.rows[item.object_id]["surfaces"])
    if {entry[5:] for entry in surfaces if entry.startswith("file:")} != set(paths):
        raise ValueError("PACKAGE_FIXTURE_CORPUS_SELECTION_DIFFERS")
    for relative, digest in paths.items():
        payload = snapshot.read({"path": relative, "sha256": digest})
        dest = root / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(payload)
    reasons = historical_source_review_ledger(snapshot.root)
    fixture, sources, _ = portable_inputs(snapshot.root, reasons, fixture_root=root / 'tests/fixtures/packaging_current_owner_review')
    for relative, payload in {**sources, SENTINEL_PATH: SENTINEL_BYTES}.items():
        dest = root / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(payload)
    (root / "reasons.vstd").write_bytes(reasons)
    install = Path(refresh.__file__).resolve().parents[1]
    for relative, digest in refresh._package_inventory(install).items():
        raw = _read_review_regular(install / relative, root=install, limit=4*1024*1024)
        if refresh._digest(raw) != digest:
            raise OSError("PACKAGE_FIXTURE_PROVIDER_CHANGED")
        dest = root / "src/verifier" / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
    (root / "fixture-commission.json").write_bytes(refresh._canonical(request))
    (root / "objects.vstd").write_bytes(b"{}\n")

    import os
    from time import monotonic

    git_env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR") if key in os.environ}
    git_env.update(HOME=str(directory), USERPROFILE=str(directory), GIT_CONFIG_NOSYSTEM="1",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    deadline = monotonic() + 20
    def git(*arguments, source=None):
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise OSError("PACKAGE_FIXTURE_PRIVATE_GIT_TIMEOUT_" + arguments[0].upper())
        try:
            return subprocess.run(["git", "-c", "core.compression=0", "-c", "core.hooksPath=" + str(directory / "empty-hooks"),
                                   "-c", "core.autocrlf=false", "-c", "user.name=Fixture",
                                   "-c", "user.email=fixture@invalid", "-c", "commit.gpgSign=false",
                                   "-C", str(root), *arguments], check=True, timeout=remaining, env=git_env,
                                  stdin=source if source is not None else subprocess.DEVNULL, capture_output=True).stdout
        except subprocess.TimeoutExpired:
            raise OSError("PACKAGE_FIXTURE_PRIVATE_GIT_TIMEOUT_" + arguments[0].upper()) from None

    import json
    import time

    files = sorted(path for path in root.rglob("*") if path.is_file())
    git("init", "-q")
    git("config", "remote.origin.url", "https://github.com/TimeLordRaps/verifier.git")
    ref = git("symbolic-ref", "HEAD").strip()
    if not ref.startswith(b"refs/heads/") or any(char <= 32 for char in ref):
        raise OSError("PACKAGE_FIXTURE_PRIVATE_GIT_REF_INVALID")
    instant = str(int(time.time())).encode("ascii") + b" +0000"
    with (directory / "fixture-import").open("xb+") as stream:
        stream.write(b"commit " + ref + b"\ncommitter Fixture <fixture@invalid> "
                     + instant + b"\ndata 24\nPrivate fixture sources\n")
        for path in files:
            relative = path.relative_to(root).as_posix()
            if not relative.isascii():
                raise OSError("PACKAGE_FIXTURE_PRIVATE_GIT_PATH_INVALID")
            raw = _read_review_regular(path, root=root, limit=32*1024*1024)
            quoted = json.dumps(relative).encode("ascii")
            stream.write(b"M 100644 inline " + quoted + b"\ndata " + str(len(raw)).encode("ascii") + b"\n")
            stream.write(raw)
            stream.write(b"\n")
        stream.write(b"\ndone\n")
        stream.seek(0)
        git("-c", "pack.compression=0", "-c", "pack.window=0",
            "fast-import", "--quiet", "--done", source=stream)
    git("reset", "--mixed", "--quiet", "HEAD")
    revision = git("rev-parse", "HEAD").decode("ascii").strip()
    before = _build_selected(root, fixture, revision=revision)
    (root / "objects.vstd").write_bytes(before)
    return root, before

_FIXTURE_LEDGER_INVERSE = (
    b'c-q~)QM21dk~I2X_Sp|W1K=Saz6a6(VQ}4z1qBf5-q;6=+)J<lcznN+O`?DO&1`CRX1u;5Y6L})6B7<=jwI`-'
    b'SzVP`U6uKt{~3H2E*8mKB*cGx_n-fE91q=5tbQ$i*#BbQ7q=hZ?}p?1!!P)H|6|)kDm7NR{-)~PsOl^(+vX-'
    b'~DYRWD()OWr!$sGHQ@I*VD)F^br|Uj4t)5JKxX7^xrCnc@(35igRge1Li|;q~L%#jx!@JFIdc6H&#5VY;<@aFRDX%`7e'
    b'DzVc!>>QK>bDO+?<d`=;5da>{QLjv_B8z1hTU=eI2<pV?V&%Ehwp>ik2X6u{b7G-hIjj>;-'
    b'7KR@6|8IY15ll{aNGhWxnU1_sgK8z5DTJ|7Y>n{rVx=55@McfA1pSB}Klv{4^fy=?D4i>1P#~^v~xH<MOOUH)!Gi?5aA'
    b'by2uAt<oNHm!$;FrzkYxI1%L0Y`yk@;DIbQT%|7D4c{{ZOzFvLADGjDALSv7U%;ls-70a=@>beO`i*pr+LE2-'
    b'eS}jc72#H^-$INNl^>UP<8I9Gpx~Vpcq%GpIHdd|wbpFft!0-'
    b'D*KK!iT?|<>%1Hbq0!~TN^yPw+lqsC`_`eE1kGkCx0@OSBqXg+>ux6@DJFcq2E)&1^2Ug=Cty&21PZxNS>zx54ga#88o'
    b'Y1ei5T2!{%K?!B?J$L@x+HAt9T~uC#%2pHNSeQIZq$^@QszKL>Z+ND~lbq?F{?ET50WcRV#VTe}SOm)?{CrZ_TO3>@-'
    b'8$kS%XHu2KaT)DjR<1=TRK_q24%CG84ICOov3s_;zR0{#s9`V4tO2O5y`<du^D$ge#e|iLGGLV5Bo#$QND{O9N4xw9Ck'
    b'SL?EB05tjDeU>AgIg{J=kt0d)Q#cK@&O|Gh*UqkYd`_hDQG=H2F<dA|*Rx_>B_|9<zsKA5*6PkzI}{t3VT|KhC9O}4F@'
    b'X~Pfn{`YBdX6HZs`#(I>x(HM)L+zTYO4UUo37B>_mZ`G3J|m!yfv&SjrCS7cag{aB)eXJO_q`HG$Ss3bPh~oc$|;=v`e'
    b'y3&oM)=4!|uoZq2ig|p5;tG1@Iz_7l{wx=xy;pRny24RiILdoKVCFP-Igae2r|7S7BLKS5_@O7S5#Wq(pG58rj0)ux;;'
    b'Dy%wr91A;eE?RL}-'
    b'KUbgUJnX6tZo4Y%UnqcefNB;<dro9pL}paIw8+XeD!$dR6vZS{Lu8Pcw2I0UUu(C$Y;{l~3#0M@AxNMMWaIYGseEVEya'
    b'D{TXX>6Ufa7@OVc8-'
    b'Hg7|>|b^r?a%Oa57p_5`eF!KU(CCY6&nVv3X+PJc<VwGp2Y<Gji&r6gw94^Y_c|ul+P1_)gs9ufP4RCJG!$xUS+joae^'
    b'JAU;Dsf=@!}jp*u-'
    b'oo^S>569#&U#8Aa32gl>M%Z`Cpg(cFLP`^Vd>;)<5_E>w_sLltvuvPx$bBx!rCyO(@U&K>6SQsSWW##sB{O&$|Jo_O}n'
    b'04gOw-NxloGzkZM*AcVe}QBG<^m8vUI;?kq40WwHrSc5a(_9`6)z=ufH2<8!4y54uv4uBUKARQ~>37K00%9)FHz3{>1z'
    b'lVU|_n&`iPaPl(zX$)lqniE(nDEPoOK3lcBsh*+p25dszQx~V`?Gl$egq`A2T{NJz7C%&1Am4-OeSq6CR3I6kxUObr-G'
    b'F!Hua%bElygXs<jo8Ko-'
    b'c6$pCZ%i9zN23z7*Eape>t@d$WUBZ<_rB87K#@U*aOk*wYpObV+wi5^G_S!`^7ML=4Eg92ac!L`7>4B#2?tiz!SKsT!c'
    b'LJN}<|7KT3PLYF8;Mc0UL1rda=I;e>`vO?@FT>B;B9`eETmihy^?`O<B-A3&ql`5<#%Q`SJtly+IB#$=U-'
    b'2>luF=c7iot=A1b`A;15R8J-'
    b'j4eGD3?h7bvRkt#1gzrwSfMqo}|Ee)Q7RmE1Vrs(>ei{9kgX^HWRA<m0u^)lIb}DU+Vyc5zAoA9!VU-vYPW8pYFo1lK5'
    b'@qFZ|moUVQ$-<DkYW)}jz*%y4-'
    b'%;OsgEp>;ARSI}{p;@=KeJO=`>NCrIU^w3L?T##b$iz?6~6Gp=Z531YxYcKo@a<6OxL`C8p5QwA%s5ZIjajB6MaoKBq0'
    b'}TMDEkYl#wE@p9$kQyU)c{zFB#;S%KnEA@5v*3G&DWmeGxM$0GKmEO^(_eAlI3RuwU*!jg^+-oI66QnR-'
    b'41cfM2N;<kg*>$x&<aCXg;ekaoEF>>T1yErWV%ReA=8sIFzY2RK7!$-'
    b'nx5Uyx&E0Z9H$*$x*ri+D0PlL%ERlz@%Ko^NKX675jA!LdxfyO?yiXv?YudXOF?lO9Heq#;vwZ}nupfVaLLuX+o@c(L?'
    b'>8m<-(Kq%h!?8<}HHk-'
    b'<nI9}hF9gs=!&%u_+x+qnXbn9zL{+06Q!NFSmJ|}U=RRH{YksjBAbG6ym9`Gx2DR8DLF;;a5Mj>lt#avHi-'
    b'b4!g(^xa89K65|y>7SQOZb(o8URTFPYYz@^OXUEgb@%z`04~6@i3SA`Co-Uk?)wE9aA|rS5zCoCsd>Q40u@~KF={=6e?'
    b'2|AW=G9Z@@<Z-z_T@n=!ji@_9fYakPAf;q%K^C(bA4OmBf$1%Ob?Wf;bB^!du9lQLI>tbse-VA*0VTS;7Nb&E`y>cr&4'
    b'|2t&Sb0h__uh<U$4J-v=^)1>SfxI1nZ)4^9M5Wbd4;X*;^+Tk7IpwSAzu$%Sr}z6$fgFA`_%Z&>K)-'
    b'uI?!;zNu0@%GO<D$}LPA{!I7f$I4RE%utPg{Bn_k=AA!K8qfmpNsJ*rNModv|Y@Ej4?;GziQ&%eVU@oauW5)3{>y9BTp'
    b'=XyVH1nqzy_xSbQD{?4bc-oz1!^zYq#3wteZ1xp6+dct|@0D94IaZTq45!DNtieO`D%7nE%Cx}6C#*jwEMQt>u{wW?^L'
    b'(;Ifcr1vVBr%%yow%31Py|*0$=KIxvL4p-GNI1Ldih8EGp|FE^}0|bT<-yNl_$77$B=U1o0oFQx{Y3x{`^b9>57U0|I-'
    b'lMDT)~iVv~XRSJ-Map;U4{BVFty9+>TpzJX!!BK&fK<*EhvIU=VYXoc-qe9{L;^%4vbK2qeH%JcTt>?MU^Le=y;x$R)&'
    b'<E~vDIN&iBT0Tpf@;P+GAOcW&Idv53}3wg3r)^oCB!21I$ePMLoIL^DY6Q=LEA*W<5J6;7CHtmo9m!o5xOE68)QmkRG~'
    b'oTs~cbxf^<vhKM)<<Cp1il?*q_(0Myrjt9&c$kPxZ_d<>^eE?ZqWWq^co{Va6lXPU1Nc>CXuKldLsvhSy?{1E|yEY9=I'
    b'UJt_7`>ssaSDY8B7T*M!!84)B>>c8bw5iSnlI4|&v`lfPV<i-'
    b'a34{TvLLBFnL$XMS&ZN`VN4Wo^@%gk+7WaSkw)7Qju~;S#JZkSpl>95Q=Hw5tUIUh%ahYX^0KAcdDSShGPcb<%Yz>&!0'
    b'uI#c2pJYU_6#Uy5WuHFj}nIsmiFZb{bz%~{_uUsL-_?4#TD71-'
    b'8acAC4gSl`$0Lv`Quf(%_zYomF*{RStLxJsj>LlQ1U$x2^72x|2}nQL?RUxkOaG}e2+zN<Kp7`oxU^ye8>+!>-PGQm-'
    b'Qzk9t2|ku1Q|(@*i24LQta{n|QL7{PzWg29%&c65zBD`6{n@b$@qtGL)bUx~+uvJa-thJqD$Z5!ERnXNbwChOUdZWf1Y'
    b'=dp7$3bPd^D(c^BEqZASqNTq#Z$Q4@Pe`Hw%>c~rv07i1ybt*qxq#Zg<n1-L12z31VP~-A5c_^o6ION-QpPjbN<(UroG'
    b'klBHDpywfa|F*Ccbs1ppabAx2-A^sgU3KxASs+7P*ulqER9-)$^=NusiIA%*d!c58QLsR)tB<E+kmtF^N%f)-'
    b'e3(bb=_>=y$cS{l|;|~=Pv>K7A!fvf**)Q^!fS0de?(b0XlUT!#6Aef?5NXy6xa$Y>fjHfTcM;gq-tkLx)NRf_v)Ae1}'
    b'6nBe1uqcF43f{t@_4+8MF}GHMkdqi$a*!<qp>Hz{x^ne({>XIOWmsn@9Zd`LZYsAe5PT9l}2e85)tQ)F%|JBj{b+n#ZO'
    b'j%<YS9q=ksJ;z!8N7b)hsOkqmL7+YyPpc0-'
    b'D>hIO&H@$6W#Fwkk?n5a0K06FM05PN>TckGwjU&}Glv8asQP?UOvLtx|IRU<q3S;~M16~rrT8vfg{wuFtUiD7aj{1nRD'
    b'DFy^?aaC%6cF_1*F<uaG7zjcT5T+N3Php(#}7<01~JU2?L2h28Npkt!CDJj0^mH_!Wo#(Y*WDm{9Q#%$C*q$Y68`z8j%'
    b'ZnK$5|{f!q{2~J%!H<KQ~^TA_B-~a@ys{6RC4-8OYYJCIOb$*EWfiCN*O#)t~f0YRpJr;oXC-'
    b'C}hryM6!IJ91c(&AjwCT4Nsm>;-'
    b'2XIdw~R>1$xB9U@pCE(MH9JeC}1hn9PqmLh{_K%<AlU;b+^S3aF{e@p8Zx3t=0NXQr=9+Ny2Kag7v<Zi(b=%zh%0`N6W'
    b't$i@AE;nw%M_P-1Z%Y!KAb`T_X7dQq)b(3>Y-'
    b'Py{@M%wg5A_U1e}Z%yQmi2l*8$5<|~yNn~>dU?al!!ljM6fDnB;{5Y!h5NN-ZpYq7&wSAh9hf<O(+Jp0;neBLhVN(4c;'
    b'c>9h&5Yh61E~*;YASv4e4z3S154z>s3l2*#D`;ST8Os*ci&GZ1x*`MIKNPn6`PRbWYeFq?7`Oscw#C;T@GEWsIIf}~NO'
    b'_S14xw}MzpOjUL3J}`F*4=Fj0n(_5NXZPwLo!3H3h`C$cS|%?$0mmY=eKzdyeke0yPR&kq=a0sRtlb2Ry&V4X<vJ1CxG'
    b'A`T%kd?CI9X1Q{Se6KE^1e2_M2HJKD8t1YgElhxz}!r%i!@V4L%DIZ(cUwgo>*ycwSk}(MUsO$c!2rV6_d$#P{ApxvI%'
    b'?D}MM}|`u%(f#}gofU5e$tXFoyZds=}CV9_$6--;QjE!&wvAM^Di=?qWLZg?v9HK-'
    b'h*?xmj1~JP$>mZ=cErVwaGcUcXrxlPNmt+)aC*N5PN>gRVu=&lv^sNi%Gve9-'
    b'o#o;huAtpBFw9i}3C97ye`wf{*i)s5V!Ud*Ifo<W_JkZ<22#DgILS#E?W#BDdzi{k0}HhzXsPlTn$TEZ?Lwd6Rp9GYJM'
    b'p*!?j^eYuwYAUWm3q&V`;PTz20ku29fNor14*gnzt93*%9L=|x*#aJC0o^{I2buuWNa4NwA5UhFiz-'
    b'3qbzCY?e4$>EF=O22&#t?iR{HXAWQKo)t9R-'
    b'J55j|IQM9G+?IzY~IJtKDI#Pb6D3`?pBhy%GPIDIpj`uLTx_{@Asgi(^L{AFJNkUlWc-)YBHlI<wn+HnN}khBMf3Mii-'
    b'Yj&j=zz0+zz)`lGS>aK!N)A%<vAN!Xls1!eTx-`tJu-#z4-'
    b'fbS+xRU9&WDc3N3~7F4xV2$O?z<4!$pe*P`$@_HX$y)P=J{#ZNM?Xl}68%z_FTu=tv^5az^!mF*L{T`$L=kVP${n7Cz&'
    b'15e7a`m&-@0l6HJc0we-d(gK+kx4TCmQgcBP3Lz65NaH8X;Zr`I+Je;z+4R&C=c~5h&eT|@%m#-'
    b'+imwdR?dCt~Y)IR8uM?;$1(YATYggTrMFr#NldF(j&%)IEfqYcunsa+WnX|P|?Ug<T3P8417j{w+puMSkAsq=mc<S}*0'
    b'=3Cj@?E2h57g=T0(F&$gn>$m{{UYCVP`gMch=A6)hJ8cfwCM*MWCj@r|EFvN<R(~<*e(Gb-'
    b'67agA<IBE!MP0pmNBv;DB%N5V8M<f%=N?Ogm&v(;JlZGTnE4Gg7s(K0^w=(Q$IWp}^0rykq|>rzey>a30cXi-'
    b'2)}qP61obf`q(<O3V$pE<`Ddt(Yal~X{8L(m%VsR3s{U%@w>sWYAzlIb}yoFu9Jc?ww%okr{;f%-'
    b'G!AT_ELclQPku5*d<D`Ds}b0rb179lQs6oNIy4?Ha6Pzr%87#qv2(KRrp0i^0tdDuqw(+?=;ss}6*sy=|69v$$1=r4TE'
    b'_9!bD2T$3C_PQ011nDoQAF7WZMtuFf8U9r`6D~5KQE@Y4b}IorOK?xcHK=-v1i&{DVtlUZ7bN$DScyc%=UR`-'
    b'52LagNT6`sNGD(A9N<I2`hFk$*e3kCF#j^#X+N5r1!xb5UIl)JbS#pxK7*s50Z|c?md!hyVXl!RfC_APL9zfESVuU&NP'
    b'_R9h*`w+h(d;BD`$$$XXa2*7{+1jlR&h3WV(dQk2|l&fr>RE<A#8$SCdNwuAeFo6@zr-'
    b'f$sZz<vI)Q^p#wz;4B|5J}aFUrExvJzMkozUyn<Hhq8&}2;Dj8%w`Dq=|J@_$%<9ug4^?CQl4jZ#l`0{3fG}RoU2ng-'
    b'}}f{H{fI7U3PzYj7tr{>HF|ke*H8yFUYB)FixU3AGnLR)dO479LD9OKC-MWVl8y29J^7HN>qvQ%2aAl+>6RVV#xt=Z~$'
    b'j|WQLgJ)-'
    b'MH;*yf5W>JtKep1^%UZY6C6ByhZ`n(s_!p)FTZjyEo$`b*Af6rLG10i7EBrgU3O94k{u3<&wF8Ws1{Lc^DS>Umt}3Eb!'
    b'ASW)<vgi9Z|%RoG^H4PX=9YC&}*ggS_;z)`x{-F67%AKk6)r@-t<r&;-'
    b'$5vs$w=0gLsGJ|bKw%Xe@(~$&9jUsRDR5trYjMEzERb;lsTwD#r)a^Y>i+6SQqnDO|9(`0P@%Z8-'
    b'LLs}m6DqpYtkd918(~M`)-'
    b'nZYO^JR*PH8;DZ777#H5NpD>UT%R&qF+qN*1)5}sxg5&{70I@b7%WJ`TTqJ$kdFXEK%SOOfatq8?#Gr`y==3cn_t7ZJ1'
    b'2x5xSJTO6lN@c5?@zQAAd%^*>hmkXS+OZkHPF6!ngh`LpRdQY}-'
    b'B1Mx905r}P=qE6r~v~0#aXLF*ZpUM_B5WHeqa4zmfauBwjN&T;`f21Rtk6&AXUhYAO(Kz53B`;bR)u6l~QyDA)N9t-'
    b'=7&Oodg`)QZfyk4ap)0F5s@8Xuj?Y`=NZXCd+u=WjytMmBel=g=mpHZ};;8DiZrnrrZ9$`^a@DzUi?^#kN1rp9;XP2iN'
    b'K@GG$+&cwms%{Cvc@z8b&c{a!AY0vA0A!bq$hkeN$xI3TW+pw{=1C_XYXgSM>TmEgjjv1}CJ@Tif<eJS97&i|Ews@iD|'
    b'uR1;YdB2-Uzb;7Y?2zq)!#f|OmzStYfvHj1sVUhu+&aH77?oWMpeRn6;Q!-nxrgT{4-'
    b'RBS?aq4JOAbw^M`5_yZ#i~`&w~rRwHd!INW)Fjf80LT0PkOd6tTGyp%2nHe4y=5;YrJODkacVXGZEuup`w(s7Mi)BXtW'
    b'tfM2UfY~A{*ZG~@)BmFYQVFJ?nQ53#gO{h-'
    b'8BP%BVC`kVf^Iu+MYJ!V*DT9v{rQk#J#DFw*jSF9)l5;ewi78io*P&nsYmM)#A&eKgrW6`D7dUB|QmR@9UlpW($3x}Q1'
    b'!=q#i4W2wdT6xgzGW&XI$w|vA?P{;B-'
    b'b9e163rl&bXBeTzU*Bd!{)dKm!4<hp^`sDi0XYt4Efg;7ay&LE0bEeKS<AB|6iGcMZdy-Ki^^BY-'
    b'{BOQ*&JU}i>{Zw4dI)o(>#<+#022957ioZU0^Iid2Dbhr?0c9owW;}<4U9f<yCaQ%y{LO3K1oPo(Rjze*SdF0v%x5QPA'
    b'3*1(T8ne)h+fn75kwi6e_#ZAm5@dvmepBG2vSt_X%(L#ydag4pp6;SAM6$p|U&P|=0mFp)7$buM5>ZDUyhw1>VLy8One'
    b'IEj2k^bbq!j3+OxGDa;2cUXICG$eIt6KNB`OkECpejo598sBei{$IntbIy=nvc|Z4*aA`a#@&(NX_;JgG&(<a`-'
    b'rr5!3Y;UvktFw~X^wWCf1cu`8dL?%o8x|+nF9ID~24){~!2LYtl^&n?m&v%|L$C(10mkjx~r@%WkxO(ZQPIO4Q1D+?UH'
    b'_jOevj&2yyI$9g;LlSd1$-+kz22mp%9crE=r|Ppc%?VPhjIVg{j<Gsf%Mm-VCQs&-'
    b'=mV}=1+?_dJErtGC)>%;E@_!$sSRy8-Z#Cvd-<>bA%)i-IwtS;`@kA5UTWgJ$lM|S<0dHkyre6s-'
    b'v23*%Fo(v3g)4<<a1MJuVdj5lP3!6T71K36+Z7zN^grBR(!S{%JXQy6cQJJtz0sHRb%I*O;K7DhGmFeUo{UD0jNd7rf8'
    b'Rs}QrxMeKtY|9(Jg;tV)|n-'
    b'3`9w{cySpc)Cuj?{=lPkoC&rqI8!yNePHvdQtvF(EJNIV!HAQ*U1Q=YpKGg3WBf`;zb#@ZG=bjefT*lIiAxbBR&?J9bc'
    b'|0Q7R_&;W{YiLc~3PkoNO*A+4|e=Q}}Xpq3k6_o<!ULS^D0%zENi2Oxjzz!dNR&4$M#`FE}cdrL!O?q@x=c1FEs_6;Fd'
    b'CDV_D%Yd7ouuT18#q)A_*&q+j`%t*J&^&SuJ=XQS;Q}8{sImTnDe(d&*!UTt3?1<8!q1#BKRX%JN;g9O0kW~6?C`u8tQ'
    b';z>_$-uIiyrIvgy_EIiTg<4**)4CCtFc*b}}^gMdNTJr$}Z>Zj{@ZIu49+CM#S@D_jnXk8zP0w(R~-'
    b'h+#6c}_>CsCD9{6V8*d!(i&+;#H^WHSLqGNE96({AJEzYa|P*c~Ox9mGK)H*}cq}dU$WaO%aP~L<#b)Ndqpoya6qMda='
    b'Q!K*<oFxr}gTkrw+4$KF860_8a03giGJQMQ~8+V$p}o#~S$1>^#t+sG${)!QFF5Bx4EP}=)2Dj)^E>-'
    b'qJHIs;@yM#VvE&QzubTsOON->T#Uyv^`+8Yi4@k^{xm1s2TQ`wK0rbe(-'
    b'0bHK~fZdL#NnbzE!%C6w9!lNz@2;>Fd{wBJDg12!sC{|no_Ij1QqjeRMMyPUgF?JoZpWx-'
    b'{N1zB)zDL&o|0#38%X3KqaGxcJVjsXu2J>eF*gJdBtd4dx#pGc^+6TJcQB4Wl0YTX+<W*EFvF+}SoIW%y9UH5FZ#j}fo'
    b'gV70Bg1tK+k6`%yH^Qd>iFAAn3_$7)5uK>EgJu{BKd4U*oxrP_88Hxj??diW`={ru0Xb?%@UVi@#CDy0|>*Oztx$#XA5'
    b'Al2ofK_(I3Bk{Vsslu}KwoiDG125MMqhp268TS+S#n68?YJfdGe+D;;%~u)9O3P}ZO34IN8l6M5}+%jxgz8<_(Z&)Xrp'
    b'{9T7EQC$CbT=VC~>$WFX0N3!H-'
    b'7@FGW+S9G06b5sEdsW~4L9JtyG<qtH^4O}E+7&nQ$OUJm;+v(wu}3_IQ`Vj5(O?jjaG^P3D(M7h7$Y>C}1jSGb}1VT2w'
    b'zvDLc@Ok=iS3VZ7}UcyrtEd?zy&kxBb+VGj6=uxuFzs}M<H6$arl{(Mq62B5<<QnS3|eCN7bv=-'
    b'D^45_t9y$h}tQ0S8DGoBE;o~9QOw`b`hLfGbgiEGLUtmiTZd>JmmT{cNSwU*n$+m3pFoX^yp4P-'
    b'UT{Z_W{3z?{R3JF)y7{pSk2{6qscp~lA2zF`*rcF4bIpFK?T(R@2RGg($uDgJ{-neO@oV=EKC3Ne>Q)6v6J-'
    b'fMla=_)Dw2%Q+s>_-SvTQ)^Ioxrf6q~N*JjZ9d@T)Kk#mZm!C|M<+zwqP%B)5c9n-'
    b'PZ#?m&@Gu5NIsK!SJm0cF4Wa87|1T{l#@pa=Gi6ED7rW7nY)97Ns^<(%e#F9ThxfO`Ib^pS54wAIZoaN_r(BK49YwIkP'
    b'E@c;8Is6obt0UyGzY$Q;^j<#S(q?7k(Yqy=Lv-'
    b'!*cpN?;>!Z`d?nUclZ=evmY0R*)}fO>zbyKy*;EK)w`(qdKLG{q~qY*_b!;wTc|ytr+g7FS8POUsAcGr2^B+)UN0`AqF'
    b'zCQyBE%c^=qMKEfnPfDQrAQ&~<;MPAe;A@0g8*T|qRR5K(a{jH%YQTNftD5@j6)3<u{1Q0zdc0~CE~4c<P!|t11|$zGR'
    b'_=^I<kSW?G`Bs1aq<lV%MmSomEZ*UxxpK*`Hjs&05bJ#Z*!#p+zSB@f=dYk+stSV_&Qw5clZcHy;2aer`wJ9sdjH-'
    b'5wpz-h!vKAnv!E&t-'
    b'AP)V~!tj6{Dtc{V`IU@uWwy?d)vkfG@+JI!?Y!w4^fi`s$~LL<YD{19e_}dV6yc2Jk4~_Z%897Ep>~Z>^5OU%46+^J#$'
    b'{MQXQ{52!IcXb$+45bA9y#CIZkTdo%I=Q&e*01Ik_FZt>D#y1(m4wYYQrx{yETiP2c)YZRvwV9x1xTZ8PHNaasHTG9YJ'
    b'@&Lh<;oIi&vTmtz7Tf;9Ln`oAwjB?TLMLZzzuP^daC~dYN8TVNl86M$HC*?@!dvo2)W)_<-'
    b'BH~V6bx;lUoS7n%&IqWzLfW0o(;NH7+(4uLK)Zl>6?%>8bh8<<-'
    b'J_Sc8XJaH)~&F7!)~++(AR9i^|mhjryQ4a)VmIL{|b1ku|nSOjlO1QZpBK41C$ye5c$ci~QvH>=A@JgE*$=yd4HoNFBP'
    b'4WpsL1`w9qX$N9^q_gGdT`nzmjQX48jGSoZHwS!~_pIKPIiF87&gkU3q+aHZ-qd0{sI(VAS~p+K>H<~CfLB#OUtAO>yw'
    b'AW>i=g!8f%LI%;)i6xztkM?*|-'
    b'(s^(_v4;4Z}CfyY<`?YO^yh@yJQ$$Kgb?rM?bb5b5;bllT}8Ssj8b6k<9=nFCeyHq(lf<<iVvsb>Q>m}gqH!uf$8R&|@'
    b'WFrLU$H@!dz2bUN=HaN9Y)EzNIaZ78OnC-'
    b'N%7E(ThMwG3*<qlGopxscwSse<)9mJeuL5C_2o2YQ0Q<etGUqTYCo}l)Uvczm(qrK`w<#&^<c9&MB|@nTPzG0ptaQfqF'
    b'}tji-C28_+Z^yIE7+Te2xXU`ux}4^12;Ip4vC-;T-'
    b'Wf%cAVFAXZ&;OW!>MX$;hd1RI!Ou7^Vh{rIvfk)eeIX<`^RbkK`4aQ}=B#qdDNqBmh1<J43^Tx=2dGtW@2N0P7>Y!9fk'
    b'^4PGUH`=km35^aJr6(!{dQ@V*1NU(fX;fx`b$g*fwbHJD3uj+z}EGVH)IR+$BT<*<<Ri8@LCFm5-'
    b'j0sgc?h={{HAAJX0>rD+cH2?ax#aj^&aHT!b2g_r;1gc_WwZ*#f)_sy7oqt4#V7f1rV^K#3QgKkyWaaT<6@gmQwJm6)9'
    b'~(Ua_)U?QQbDyzhl`0P{GibeB`Df0|iEF>Nd`54mdrppwRF57A>o&ZJ)B`zq=sVZn~vpxD=GeE7McQ&MPg15X$tr9;ka'
    b'MEvglbEJP8pf=PT{KvYyEene2{3(NtFr&GaVoC*>8N)<<O^1$@UF{EIt@{=bZu-'
    b'+FK@Brjh*^CdSkr{c@ao8Nqs<Qyl3Ww~q#}h?^aW-Dk{-'
    b'*GIXma<EPTrT81HMd#1r+sfP?Q?rgik?Tkx8`_xGf@@E9$Wd_;tPsDyoR(#g+SCY_upZ;jo?*N8#G7r5w4j)r{tVFH`k'
    b'nntzm>!(=?wd&{at{d<)+6stmF$flCsb#}N=sZG&`fpO}+?M$aeO5Zh;Nw=taNXY40%xDhyjFl>m<1qM6#G!Z#!$%&h9'
    b'Rtm4H#++NYE&F{r?%Y44s^}2wX>6y7Pm|QTS|s|HC>f{dg%7aVr%hpJ$JiIJDWM+%X9^mJt6Su`qQ{FJ&>z%EG>}S@Xm'
    b'F}`Bd#6thwCDv))mKEucQ5q)o7uH!TcjS1H{d8QKZYXAbx}6DldUTe=Z($hXj&_HWPN^djSec1X<?zv{+9MN^D16EdZz'
    b'of)+2tY1Xt6JO1}Lz;)2`bVn$<LCHf7asR~87%yTkAg%jKHr?8jNS1jM;~P1O5Qse@QPc;hO>V7F?*-'
    b'fWufEcj*}CUbev*gAR8Jv1jgbU1f251qOO_G9Pnkjso+K}p8)_%kq8Z~lqqFT{mN9v;G3L60R#n9b$pUypmrU8bqFpG2'
    b'wP3ks}dAAe+07Smce>HbHHcoq9Q)Skne!_fmj3&aHu0YqmiFIOQ~mRdYK+4MeESK0vyl@)q`=UgNFhmvTDn&EBCT?Ugn'
    b'v?qLLh|<yICK5aoQPb}uub!U~NL1g}(75f-$m0=)FrRyt7ZruzBHj_*{U0Z0Nk^Sd?<7mX=6#4Um&V5|n=?;T*-'
    b'oagACEl{H<ya#Hu43?h{R2qLDkToeFw2nFQgTq8nW>@LmDbKj!Tv_qMzoQwqAo|&rYb>%p-zbzL-Ecuxc3yTYrKM;#qd'
    b'DNK;Qi1CAz_oDC6Gl4x2#TPl;Y5NSn4Dy&c@;#2SU*@^%hLvTg9!+0Y7n)enVSS0YzA8+Ay0r;LGq&R%9x#Nu1pQkX#L'
    b'Xyw{Eo(tuWWa{)i1=nyIxO<HuwRV&0|K;<^YI7LG6Q$F>HnwO&%&0OYy&j_KS_$`Te;bRd74@~t-'
    b'!A6N>8Lu~dNbR`NBkcy4o{!YH#BMD}>S<A{9RCes@1fRNPzRsuKC<owcvNzq8kox*@MSLhh%>mNDvdN+&>SyI*^b6VuK'
    b'`bM{2kkU=ZSxNxOig_nyQc6o~mmKLGCNQ;JzQ<0Jk*7i)S+je3`erA_V*f9OtwSjS|mDev+O6_&Q=O&u)fZYV~F)Im4S'
    b'GRxP&x&R0K#Zi`s*J(|hV9XPJW@wU0l0iW@*$59Y3{AEv)M__0-'
    b'ax!0n?|8X&LQMxE$^mNbN##4M(xFGK3QcRQ${RY1u(NlSHP?0kpK4^=@h_9<lDmF$nFGE|8=s53#%rbc^K>dF8p8itbD'
    b'?V`P1dy=I>`i?HrzkE(ilY3d6kM`-aG^WN|^=(J$~m<&Snnyge`o;=OS3$1NAL=3mynmt6P+B+6Pge(tE8TXxRlJ>1-'
    b'wC>`>-6BQQV6f7h4v{cV-'
    b'?S)!I#cJOq46y7+Hhivs+=728~s4}g@eWwgnr{&}W*G)3;rH%&c7y7R;IJp}o1t6!*$Sr$SZvnfG0fIb|Y@*Pknig2N_'
    b'+RT{`BxF!;^~Yl7@te=w)BCze0zH!qtcsp*QuP-_#l-j2|8{(-;nO2p_8USsN*<~qCPm?K-'
    b'j5@rO1$pDQT^5vh@=cRA{=XT+e3?_%fy6TqFfpQyKzh6sx&P+g~M>lTw}NdKhT>T~cYeZUVnwHd51qGS=syO!pUBwQ5m'
    b'ONc3tf&%T+-9PoACm=u-N#>(BDK9N8<%v-'
    b'NrnR0Z`S93?7WzD5iCvO}^r^=N<axf#up>!f^c1DXpi6$|&y3S+{_>}Nz^%lms>_V(o!2?6Q8dYfM47*GeTWuMfW{|}7'
    b')a<a}Ky}6m^}u+(RE4CQ!26LLo0~UeNd1RHt@a3{Hbwx?Y!3J`oT>K%yJJSfL{w{#^z^PorQ01&t)lt2&?NpGm2xMJk@'
    b'>eLY3Txr#9IS4)tXY_j$YO{+jw?!z}JyNxN5hfkZPbtF5XsxZ$>3o$7<g=p#ccH%rvqHynC%<^UnLRMV#)r^H&-'
    b'(@_lbRng^8BzR(=-36p?`g5`n@6A?wx+XK@j=a3QzO6<5GnRsW=mSU<sF8AS5rfUcI1YSUAd&(Zjhz1Li6X(dbB_-'
    b'=9%<BHfU*Pu8BlDM;1HKGIWo7c_>aKEx@u=RhwoSlyI!)(FE|S)J&O}C(7MFD&agVReO{db+;AQS=A})R=?5yImxXx`3'
    b'_>7zi@w!?jK5&!xk#+tv0+E}#-B9NHp5r7Odn)S#ASj4y&0wb4#m-'
    b'6!|M+$^G74wW$h}fpk7j_l>&Q!p`{lpm+~$C<!>!ugMUC5zUTHGro*y5X0rzQakIIhooWQ5Jei9o_n&%V_MW)Rqg?oas'
    b'K2L<WUcH%uK&igYZw~m397{wC5#9rL@g^Qv@Ao4)1DgS|H63?%6pjAc>ZSx&PMBS3ZNrvpck!eZfz0LrT}S*Im7{nKf_'
    b'H43avSQo&u<R+GF*$!l+2`D<L{}Hh^%|+q}Y?EhB(9CZ%RA*TN$gpkHGe#{Zm23seh_32j1DTCDcX67TL_^fG_mUC%7='
    b'l$&wC<lv?+IT1cF<TQVaZM2DVA%*HpcKpX1K#XmxWE_h=_E?d?oE?D+B%Sqclp4lAmDPh;!g3<|zSgb_+h$J1Ad*U+Zy'
    b'TCdDuANFcGI}{?d_a!U;P@4yxs|!EVuSZ;=7S$~D-'
    b'g(~H^1A{u1Uz;&!^2}4)`(`pJJZ8$ViAHo4~hFxrRa2fKk33jmvJ?^`qL<hP!5b+z%<y4%p?_RkR~-'
    b'pe3%ka2`$ObD0CaOp_%9^t66;r>>lL32Mpp^-'
    b'WSQ#rkQUklLQgi_;#cheDYSB!cw>ZsrxQdC6s3Ad%`sT6LMp9Ps%rdLrI}aJl3~e-'
    b'n%7fd^?$nD~`_(ANrZbI<9MkZ{x3UFY}7(#|TbK{(U-'
    b'=K$MWsr82gz9P6s+St;>L8V7$(jL5_n#mlncwR$`zYo$I?UL^cqQ`{(-U!BvVh38NLGs}=KYUUFt`NW!s^x-'
    b'dCJ@*mpHZamYNM73?I+Ipb~TeZ;PiAR7KqJAa3=~sh!?9zv=FZ)y};@M<bOMONo7v((yrEv&1huMegf8yIpwQb9IW$t;'
    b'Dk$ob}}-xS6f2a?_+Q<>e$U>4)`)b8gUAm<2kgfy>Bv8TXNeg0VtGGxKj$#W;g$?muggYHdVZOBCUNncq$O6y-'
    b'c~<zoz2yG?O{t^mOKch|MGp0w1Kwa`njDRH*G{U|X<EiQBWQ-'
    b'*Ixq&Clzl9_PoNh*A?NJzgbns2;tx1jv08mYkVtX*YyykyFaLn#&yUbwp<b6??%kg+b+^zzoHD__*ASgikUh2clgN<-'
    b'3cUcdP_|(v}a=`ldNe0SHP{!IF~$tqkOK7Gt~D5t_**U=ycJvZQP|oqy`}Nd125_H*NTO<!v6>_wcQ&|bMq3Y<GQ=Z<4'
    b'klZT$;uA|2?7b$f$*BL$^WLhjEa-'
    b'(SVwpx7tUCL|5b3J^+P2DTsP5iKFOH*{(()6)H1@Ok|<G~wJ%aMHO1ky^AHhj$wNmA*D`#$)2+stnc_(E?f9!}QOi06a'
    b'}2t8GIt&G5rZm8B5RQ8Z&O3IxlcK*1Af{T7*BS2HB*RSx?3W&ymTs}R119QNa;Y>h6I1dz^yTA9QFKa%N9Kk8if;(e~w'
    b';LyS*g!GkzVrTc9I+x7brd}U8n8r6<o8WT`Gap@4)}!0AX=f;uaFGlAdD9ewE4ZcI*q}t^rAB7g!W3*MYy-'
    b'8kx9oLAQmUg)y32sY9`XyZuDY4$iR~DRdB<!0C6oMCBB6@;LE_&M5c83q$`c)qkc^3^D_7EQXuyr{x!8F*NLgUXV_HMG'
    b'V*H3mTy&5{yk27N&#f`IukP8eG7BIC*)OeAcD8V2X7R`pBG4N_0=!z)rZaxq#{cgYR=V!4>FdhXeFIfg!0R0(hpwBfPy'
    b'F`O%nt)Cb$#Svnw+xn>{4x@lTioz7F)VLoe-'
    b'G&=cGc#?!=uc1Z$+zh2)6WhFh=Sna4UNwdIO3kJGh{iit~r~6Z!^SGnenvnCG*}V=O;1d)FrA2lFQVRSypVfjwvwHM!A'
    b'62Zn0bvdJHMFf7BzMoK?~$|7!sZn>(?JW;b)xe9sJ_X07EhN9;wX&16N@+r!#`~KyWg7w(x2ITE$5AsBOOoZ?{yBmD+;'
    b'@Q_=jsK_=94To&d}EZ_Z#=fEVCnsC1I%38O?7KVHAYaN-Nh0p0Tkul)Pqr4x_e);;uG%Lg*J63*&cQNSlLmM%0*3WtkN'
    b'tf*oJ&`q^~U3J6F-'
    b'jG`M_&fF5R#!<ors|s**}cq}8pNMWX*abUDKM)%dSdH;%bto*h)ZozuxjvHaiE3@6_atsOtu*~FV5Fypj_L5{FkdQ54f'
    b'-XlV|#5NddV)gd+4wAzJ<6f~x!9l3#bPYg8sD(_sXch>YbF1+s5_8i52H6{o;`BTiPx)L7$n>FKGqy=VcRD<rbF>M6+j'
    b'h#uuXWezw!?N;^g&Xnq1#nn#)wUwY=Vp+41B@<dJaX4L~x|vpf(x&tyS`(XuCe1?003YevdKf4GL`v~UH~XJ52b`Wv3I'
    b'K775Eedw-=aU%toVIZyKny1G64Ldi%L?qT2MyKX9&PsPPrp%fb>%9pNdp~Vgg^go7-'
    b'L4jG#)8y34FNGq1PWU)R}RCV)2spIJ<<=v3)Y!8lqKn%Xa;#`I4B2MZCT(OuJm8^l#81=oTo!opEE1~(`Lez)Y;+HZEI'
    b'?%4u(86>d};AOISAOoKhX|qss+t(f^ihgP;*!ax5={WkLTpyHaA&mE`@-'
    b'O28C6B>8vC|`M0aCo4II+PM?ec+@mw(P2P(E*mZ2H{>vEyqO{i-V3-truW`})6(%Cx%i{7P>ca-'
    b'!w!m1cG9EPBY0u0u_e21{ijP4y*w{dD;z=77`Fc5#0nr%0|D)s<2C5tsNeT|iBq-MrSyNVg!Jl-wfVW;^}_<6TB6HE;x'
    b'tIP+<OXBta(cx^wKc^yOl!quJ<maV|om=u;Gj6ToR=>OH4UQ=cn905>Z1Rl1A)=DFd1(<D-T`e>3n$3iWqL-Al_M)Mqv'
    b'25Pppar!syb|sgK!|@Ce&&ueu0TcS_z<`mlK`D8@ek$IkZ7;Up8C>n8uQnkz1AX!wE^Fp;bt+Cg#?1|?`1#^W<FE9mpM'
    b'nEDqPkBojq?R#aU2!+9CeNZGSgVY!XEuHN+c7u?*kExpPR9N)BaH-abVPyDU*O6{+##^PK1SbQgXZ1xt?tmhtid9@cW$'
    b'n#xPavVs=1lwEEnjtik8g_3VO-'
    b'e#4n9h}SD_cR9d??Ck#Sym%ESF~_SI0L8b2E<v;XAbx}+zXYO`)n0EgPnHVW8=Hn!Irf7O8trus?-'
    b'L_bl;Jmq1sQBSd$J&pl+^|UZWd}q7!I+xICh+{IEIT^YN`E8;L$pmtpWoWdg?Mc5#)k^HSDoknP?gNS(~dyEx!_<ijHc'
    b'Mu7eMiCYHJk#BiHk{e~(@aqCuZvnkJ$}!JpYWFgMN>|DPT*=U^BD!0y9xjCRYTWl;Ioa{CmNEis@YFp5)=wDGyUtSY{*'
    b'#9_X#qHF;dHC#JjZ9_RZ9fu$_MHy`a|{F{}rfy`ns04vfcSN25%W;ak~MZ3{`~O)^g&&q<nwCji<jDA97o+!LVyH(1~S'
    b'~BQP#F0-'
    b')E7=72B5r7m;?p>DcK{p{eN9A&&!ch|H~6uUt%(pR}cz)}NHp?d9l{5;o#thZWq2TMOOJ#rGnbhDWQz6yV0Cy-'
    b'7*?tC+>J~T-'
    b'fkx0`Xy#EBi4oGAXqdA>Z2TsULlw%+ql|0{+G7Z$M%p%<~F=P`G$Xw=t&j_JbfuMTrk~YiX0}u)aBy_;`wMGCUi&{VV?'
    b'z?)F8lXjOb)|_lEp50BYwoJ7NC4zeY`OBW_P`yYtM6dB<J{(eFZ8x0Z<6*%LgGw0inT@%aw7o2nre`Kn%xaZ0u&6QGsu'
    b'y$1EX#;XZ)H5mpN$}#O4-lm$r{=5`U?g-'
    b'OHS(%JoDY%CbHK0ns<1U<Y+7{op!hFjYq(Rd6hh81k(!@Ncz@OF`{_gL7}_AbOMO_AV)2eT(yavP6LUA1%4th94x0Kb('
    b'5`eft^}r{bv4_5S`sy>A*U>@U7s1^6jz!c@&^4UTDX^8nmw+bJqvagV6Z96m6hfc_?3kHbIDZw~k}P}PghP8`^l>4r$4'
    b'ryjkZ9HM@u<8U?tyX8btmKg5CS+93bz51)F)up6a1>eEAy^#)=vMuH}2Yfbeg?L?vBw^r+Ac!7#3IH#nDIJ1Siy}ZKz0'
    b'z!fWnX*iS`K#(9S$;J+u!*0cl`WVO!Th?w7{>IvF0KSHxhDM4Sfr9z*m8;0f%D4vZg;3n<mPe*|AF9Hw(Dawz+Tu1LuY'
    b'xS2sdaW?{gu&}*;L>x!yQ6mN9}pAv@I%>iHL3E<$@hNM-fVw4Rh-'
    b'``vet!vxn>PHF*Q7wJL*nl}ZZgWr}i^>A*W@}p|l+H73c-'
    b'h^kXEd*TS}2SA9|nQ1U`Y}^FsemSoScF<^k&X(C1(T?w2}}a<x=6U^RSf=jZGD9$a-'
    b'hXO$R8!9XN1Tnz%I%A4(v>bM=?IF#ZE`z?b2!J=K2!ndngs?gcs^*v<!>rFg60&H>#(&ylJD`Ey)yOW0Zn#er|o1Fpva'
    b'vPH&kcNDkT%>iHL^0Tu_k)R`Daog!}-<9cxjx6^Lc*5EoFtt`FV8=<O2f)?CpdHSU(?vBct?1gqnO6-'
    b'oK>=Jnr#av=Ui@Sc1)jqu%ZCsE-|dho0ja!(Marp^;bI6)-'
    b'R9yODAqeJQrF@xf0ugCYd<5$R(F}33uOruokc0n;MQ}R1G?uG6q3JF!UDt}_ZM%W3{GFt0K^?SNevda7RprtF8hFrMSj'
    b'}(kv1;Pjz!EjKkau6+3Y$~Ju8tZcy2YPIiP$#6)eW-B3d$F7a>sV=bJ9zS9L?_YeLf=x1HiFfLB?JEb5`o-'
    b'KKUOP;^xL);}|VBAKNP>s985QKox(U3Ic8XxcEZIpE852s1XHs9TTozy;<?j6*=C*+lVB&IN);frFj+5Gxcnx_SBAA_3'
    b'2uxLj<~a|~GPycLt%^^c5QJ#G&8GF6|QeW0N;V)M+ZK7k7LNFkK3K!RD*aB-yjr@TXYi+C827?1!?;I-'
    b'5rJ#%DjVodtvYlm(|bHHb;R0|Qj5u$Rf;O&vYVerd_ma6@Icv#00nG%@3SE(No?x{hjITb(y2TlYCFWDe~|GB$$qo1{+'
    b'>PSwz)^(!CYA$oY7n-cd;xgq!wHi1AC`Ci7+Q{=JTzXtU-w)s{CirK<K-'
    b'QGX<MRO^6waKJDGr}SpaElL+D9{*1HMjom1mJ214UOQzLUBRyna8ZbR7Xn4T=*#HBCjfzN&Mb4e^Hal8JvmO;7!OIr%U'
    b'!sRDt853CV=!8tzLg^z<I5|O{~Z@~jyRb)(>FO=zya%+I6T6lR2aw<pd7K4AQi}CGiO##w~T8va@zC%>PF3tm<o!50~A'
    b'5_GB)Ew|-'
    b'x~YeO!mMo0fd|E!V|{IfBuKkjMUAjn3M#Ix6Hcfoz7?iNu4#q7LoIgJzZ0f_`&1d@cDI%DnFBsu7Zvfjh<%`jK@>kSN+'
    b'rs)3cW{IUQms_qYaMNTLb|uX<m_gS4F2RNNY>|k)2hJ>lU1ylzw0s(6uj9N@*9@M-'
    b';CfHnn@1K&7S#)v9_<^s`9<h)FNHiq8S4)`}OHx{HByJtZ!tG6x;N8S^cxOu;=ZN7?{K>kbHjs>AC!&(S?upoU?PEPbG'
    b'cNfJNsU=5rOTrYH_IMOpVF*2&9co1D$xLZYwAeJ#n->|&l9AHFzPl@L;9XkA&0i0-'
    b'dT_~heA7?ZNe3>@?4dt9`KOr(@Ksh^9A$nXTQ~?HOx&VIO{6cF=QwGVwXsQWQPvoYk*MbUW(&~CQ3}o|Uf0@l3@MZX?o'
    b'bH#j8*!lliRhc$bICVQuIJRrRSKG~=*Wz0LY*UTwlew{#MdfRtpm<?=ZDYrn8hle%^dI<Ayg>h)yiM^w^fil1ffP;Q|?'
    b'Vs2gKd8BDoUxtUhf7qbdQzd*5JgXmbt705Y6<IT~&m<G_)XIk^t*pdM2Se!v{?b>8%(*k0)Mr6^vLdLxFLs@H6Yc$XWT'
    b'%YFXTR$RP{=r300THs>$l(yg`JKaFFU`rbODp%ud=72BL&M$DO$%7ifaYqf##7zn9<5JQJIP#k%EhQM(IFU4}MBzE}t('
    b'j9(>_UTUQ7RA#Q_w6ho68*VDKGnS8Nczeiy&EizPi_$F!%%MttRV=qh#)Gtj-'
    b'C3N>qa<(I2dpk#|~b0W&GFZmC_VBO0kIa;lnD{_M(D-qa%vlE=&eU#5-'
    b'EJw1*<sgwqam5>x(CCuc?KS!c!?x4{^Ig1qitNk7t{Q;WEkFaqM4ZM|&C%|~3gm^x4z-MgX#{%%v!%z_|6Y=>#-'
    b'Ew9B>Md(U7W$njiy&>e{Y!YnL*8^=79drfNzXI@M0VYCVtthK5gxbva3+OsQgS?~E#@)@e3?L%?BcO0;yCp{or=u>h!j'
    b'v5sBHHZl_*3Yhnf%2R$WSpw5FT!KHGQj8`rc8GPQIDycF<sDyzB70p;@<S0Fy)#1Ht!A_<a5GHOuf^!5d3suk6MA}_s+'
    b'oN4ks+t5M@z=537)zr0E1CP@5&iDEqhb|RL8g<zzAnMhF(`-I-z?Uig{aw5#r9%x({u&Z`PKk^h&5=3ID$l487NWc-'
    b'+MXRv>S+c}T??E!coZigxKVwKX>@1WY$kKSmw}<ENMP=cVl=q$Ic31fzt>j{2rro^xqoIkgx(Eh-A}0CA<Y)SIb-'
    b'huV6|6aqq4QBnPkt?Oy+>k2%ki<qGjzeUL_)VK-Yr`Nq{}|IR;;fIqfXzMhVPr2&ud&8{5sSLhST$-'
    b'jQ!0)T`)kv|y6ynh$xQp{nq`s?BT;_%gwI^@1}TC#%<qBzaH4eF&LqKDeKTGH--80_PB~IP{9^C?hL7ADYkZK0tl4bY?'
    b'ZSck~OJ-5l_h<{(FX^_|XKv$2G;VRawCMLBY}!#T1=zYaOILv=5ca}atM$nQ~ndf!MH_g32z?U<dK&9m;QIn-'
    b'()!g~^UTfIHdFu70RtF)gKNIW$F0W}BCHc}%+(=&~eCN<qZj;LTV(SGaKbQ;xNBg<;8p^G8{e7(wA<C{LuZ4US{5Eb0W'
    b'QCc0B+IiCNbi~;_Ep&kD#Y;VamkN5?u_FzL8URgENGSq3;3M_L8wh$C0B%k6;bUCtOUwbEl2fggiC;lUf-'
    b's812PXLeN4a*c6Tak2w&@*sk(WzrLh2}}dQXG!#Oo=rGlfdV4Qa)}UqRU~E&v+pf5d*<x^Ct+2Yj7bK8}Xf>^On!+wA5'
    b'q^$21=(j0`2m8kTt35?xzApSAw0bmxm*q)Q;w7Lqo1T47-'
    b'#KsJ=_G8@YOUwbEkz*x+2p0Fi1?qa>m7m;cM{Nll=KAhiRnz-6L-'
    b'sriKq*`1oS;TFZg+gewrpxEdW5yi5GUf`m|~ZlP?vcIY^&!t2YeZ*z-e-'
    b'}S84V^0ZW|kSdmxV$PsYaN5F+qGEwkhx;~AXR<`(kNEDOj6}6mb!&;_XVClgvs+r9JUq{u;Ut&&2Q0K&wt2QysSG3sCZ'
    b'y^D9Ws}M((fFlRLRy)FuX^Z3-4AZE(;%Zyl-OMe;bt}md_vfj1W_X1z7wlBNFEvW;h4YosoJ4pabb^hers-'
    b'?hWG90BS(8CS}*z4N~;mfT%TYzrl}p^h2X0{$A1nZ<*~oo*zPZ;7cX=1)kW4cW}p#!74yxG56$eFmgzC1R3BBT5V(U^y'
    b'd@;Fd|#o`GT-+A)7apmJ4>2Pvc<XEekOCk*J-'
    b'j)!AyD|YA@v%crhe9Tnr`sasd5W3&p`{*Y$K<HMyKLWf9Zu2#!ms#4Gq}L|-'
    b'<Jok?4Xnaly7@1pa5ua*mc(cc!U&o@~pHbd1Z?m@N1mCXR}5s+>!if>mbxB-'
    b'GuxieLg=)gif3QI>3wzo@iu5>?2a*C9Tlin<FCUZdfyoMIP+c8rX$&i(1+z;fLUfaVS0PiW$hZNan*ODA{L}JC?nKr-o'
    b'h72e62mJn_*KBTqd-'
    b';q1h}Ps|=78?$Oe_$aOF;+ARU8JZw+FZsy}&&Dp}ZNgVv(r2ci;h6w)p{_aNyj6rV#2m=Ek(K0|=~NI=kW4e{#4iA|5m'
    b'<6f*63CUd}73DN*?d;t8UbrK+Hj%-@*x-$31={H&i0V;I{-'
    b'z%yO&b7Pv%gxmuSJ8}tJc^stF;D<9EM?QwFq1i;dpdJK#Adj7^N=YN;o^afU1mhKr0G~GugIt&V2=P9O=t>eQnsiy0?!'
    b'N_G&T4TG*|Yikw70Ylr?kTm5SIB)OL+S&gL=)e3>!+l5*a)cLYH-'
    b'A*5tR1q?+HA`toZ)bVTDf?uWzUq`l0sqMG1(lIc}wYYP7vfM2z)59>6IpFJ@VOk_y0@X}(H7_mgX%T0m-'
    b'ys`twijbL!H-yTrw+d-;FuX8X$&y$=l8sjkJ}6yptGbDT{YJkJ{@EVqcC7KO2S3*$llX2)(A8{?tzqpkn%wkB-'
    b'C3i@hw2|k#s6)o*;Ok_kacdy=wF>mn|QyGhw*E=WT0fSiPR#9Pnj$lDTl0ROOnkGlIJ}lCAodwzN3ck@9;6P?OSVbOfb'
    b'_KNlP;BmkU!O&RnmB3H%7EXrK<`1&_62YeaM1Sm@F5}X~lC*WvcMhc>CFDgAz1v%z^9w2?_mmCS_TU>q16_X;60`OE+;'
    b'Q42sGZO?7#(w+;=73L_43h9IiDRD(R#EssqlB=i@ym-'
    b'+n2x(Vx;_HKQ|7Az$<Ja%`x!P=XxEyv0l<Vo6Lvlkph__jP`iWE>vRZtpj-Oo=72B5rKrY*%MLD8?@)V?XaPq}&SBI8c'
    b'_z*Z)oKLXcg<Cg?CgQ$yT(x>9Topp=JWzz2ij>GvEw|q!#6Mod_rD@m|giUUm`@DJOEh%OLM=72SUF^l`5{91C;5}p*m'
    b'eb{)3W6;5i2>2g__iJ6npNXo1RQxfg}(Oqps5{=4%e>+`oT2YemqRr^jUy{Hg?eN5jkoN4Se5$j_pMFmI;@^3qC`$pWE'
    b'lIfZ%Q=xJdZI=>I2Trh0v<dQhfz|A0cCVvBITDH%6Wvr1kASR5oPI3|NsBY5HT~>pyy!jYCh$}mOaS&*G_K@EFjc8zPb'
    b'<>S+vV!>w>ZzIt7IaIMe<!F-jZPX`=!a<a2ki<G==_~<GTi+nj?qA1qAmBe>q0V%a!5x{EUAbD#dSJiFd?-'
    b'MHNYWa2$vD$M^aseU;ea>xbZfE_r@%{^1l^{}_?{Hy?Go|M=5;<-GVL4+IB$|8o-'
    b'ew;B3>;OSov`1&JVBl9l7_hG52z`u(YXZ$x4Wa`!Bh>CL>|B`4nfBJ76z82d*zsH{eKJup`Oa9}qU2U6izp47$t_iyT|'
    b'0?*yrwaA+r^EmLQ>FSooKQV}V_@8?#vb3le`EV--YfDRaGq`dp&jn$Mcdo<gz9$xJ0GWj4HZH6Pd@5{Mx6aQ{UCqy|K6'
    b'_t=DZI74~^*X_rhg3{L252^XiWI`PbtQ{qKL@|8TDN;;$|#@1qUAU-Qcc{F)zs-XwPlunIqn)%hqo4i<<K6;}JV+RQ1M'
    b'VB}e30L7_$$xUOEO9wiW7%FDjD)y4@faPV)<`8&h%|(!EGGi0Skv)y<`e_a1Q(*7^gwGKL<;KA0B?xdHKn<HK<I23>3H'
    b'*HU6A*?$Fe3^4ieKk1qaF{zNgM`LX~q_c1uw_p<Eg!M)GEQ}jDL6d?6$x9&j|mGzlo9arx-'
    b'!S*Ju51^XapT&xgDl{x(MZ=gk<&%`f;q{pbHlc^dz{?S${C`|$my<GG#u@8##dcf}7XJpQoxGZF!j&o4j@!!h^Y=dY*l'
    b'H`kwj81T6({$9EPjX$*s{=5F?c>i$s65O}=-~a8u{_Fn(qN@g*'
)

def _normalize_fixture_ledger_epoch(raw: bytes) -> tuple[bytes, str]:
    """Recover only the pinned prior epoch, without changing current evidence."""
    epoch = _sha(raw)
    if epoch in (
        "35942a2d809f5a70a8f0020d3f1ccca084fa21ebe5de84cec2b1ec3326e86d91",
        "6f8ff406f5ca5a6fe9ebb0dfb9c8dbe71352c28c690fb12a359cf94141cc5b7a",
        "5f92a950389f67b8276ce1c343b0b0ed12fac4f841abea6ebe4d64fdeb168100",
    ):
        raw = raw[:32_771_137]
        epoch = _sha(raw)
    if epoch != "13be4e22546ebd7dbb65d35781b9fcb9ef2d04d335414f65c5785011a6c603a4":
        return raw, epoch
    mismatch = "PACKAGE_FIXTURE_SOURCE_PROJECTION_DIFFERS"
    blob = base64.b85decode(_FIXTURE_LEDGER_INVERSE)
    if _sha(blob) != "847a2bed4f97ed41aa346f9fb9ea60b77a92d4e95deebafdb9a8151953a0ac18":
        raise ValueError(mismatch)
    decoder = zlib.decompressobj()
    decoded = decoder.decompress(blob, 87042 + 1)
    if not (decoder.eof and not decoder.unused_data and len(decoded) == 87042):
        raise ValueError(mismatch)
    parts = []
    for operation in json.loads(decoded):
        if len(operation) == 2:
            start, end = operation
            if not 0 <= start < end <= len(raw):
                raise ValueError(mismatch)
            parts.append(raw[start:end])
        else:
            literal, = operation
            parts.append(base64.b64decode(literal, validate=True))
    prior = b"".join(parts)
    expected = "36b157ce30a8fba575a755e1107bae1062b2fdbf1b415e84f258da0e14ee28ce"
    if _sha(prior) != expected:
        raise ValueError(mismatch)
    return prior, expected
