#!/usr/bin/env python3
"""Generates the hostile-file corpus for the fuzz targets (UNX-SEC-02).

Every seed is deliberately malformed: truncations, length lies, overflow
varints, huge declared counts, deep nesting, duplicate keys, traversal
shapes. Seeds are tiny (largest well under 1 MiB) so CI replays them in
seconds before libFuzzer mutation starts.

Run from the repo root:  python3 fuzz/gen_corpus.py
"""

import json
import pathlib
import struct

ROOT = pathlib.Path(__file__).parent / "corpus"
U32MAX = 0xFFFFFFFF
U64MAX = (1 << 64) - 1


def w(target: str, name: str, data: bytes) -> None:
    d = ROOT / target
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_bytes(data)


def gguf(version=3, kv_count=1, tensor_count=1):
    # Real GGUF layout: magic (4s), version (u32), tensor_count (u64), kv_count (u64).
    return struct.pack("<4sIQQ", b"GGUF", version, tensor_count, kv_count)


def gguf_header_seeds() -> None:
    t = "fuzz_gguf_header"
    w(t, "01_truncated_4b", b"GGUF")
    w(t, "02_truncated_12b", gguf()[:12])
    w(t, "03_version_zero", gguf(version=0))
    w(t, "04_version_max", gguf(version=U32MAX))
    w(t, "05_kv_count_u64max", gguf(kv_count=U64MAX))
    w(t, "06_tensor_count_u64max", gguf(tensor_count=U64MAX))
    kv = struct.pack("<Q", U64MAX) + b"general.architecture"
    w(t, "07_key_len_lie", gguf() + kv)
    key = b"general.name"
    entry = struct.pack("<Q", len(key)) + key + struct.pack("<I", 8)
    entry += struct.pack("<I", 4) + struct.pack("<I", 10)
    entry += struct.pack("<Q", U64MAX)
    w(t, "08_array_count_then_len_lie", gguf() + entry)
    cur = struct.pack("<I", 4) + struct.pack("<Q", 1) + b"x"
    for _ in range(24):
        cur = struct.pack("<I", 8) + struct.pack("<Q", 1) + cur
    entry = struct.pack("<Q", len(key)) + key + cur
    w(t, "09_nested_arrays", gguf() + entry)
    w(t, "10_bad_magic", gguf(version=3)[:3] + b"GGUI" + gguf()[7:])
    w(t, "11_kv_count_billion", gguf(kv_count=10**9, tensor_count=10**9))


def gguf_tensor_seeds() -> None:
    t = "fuzz_gguf_tensors"

    def tensor(name=b"blk.0.weight", n_dims=2, dims=(4, 4), ttype=0, offset=0):
        out = struct.pack("<Q", len(name)) + name
        out += struct.pack("<I", n_dims)
        for d in dims[:n_dims]:
            out += struct.pack("<Q", d)
        out += struct.pack("<I", ttype) + struct.pack("<Q", offset)
        return out

    w(t, "01_count_lie", struct.pack("<Q", U64MAX))
    w(t, "02_dim_count_u32max", tensor(n_dims=U32MAX))
    w(t, "03_dims_gigantic", tensor(n_dims=2, dims=(2**62, 2**62)))
    w(t, "04_name_len_lie", struct.pack("<Q", 2**60) + b"w")
    w(t, "05_offset_lie", tensor(offset=2**63))
    w(t, "06_empty", b"")
    w(t, "07_dim_count_zero", tensor(n_dims=0))
    w(t, "08_dims_truncated", tensor(n_dims=6, dims=(1, 2)))


def st(header_json: bytes) -> bytes:
    return struct.pack("<Q", len(header_json)) + header_json


def safetensors_seeds() -> None:
    t = "fuzz_safetensors_header"
    w(t, "01_len_u64max", struct.pack("<Q", U64MAX))
    w(t, "02_len_zero", struct.pack("<Q", 0))
    w(t, "03_len_two_empty", struct.pack("<Q", 2) + b"  ")
    w(t, "04_len_lies_short_body", struct.pack("<Q", 10**6) + b"{}")
    valid = json.dumps(
        {"weight": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]}}
    ).encode()
    w(t, "05_valid_shape", st(valid))
    w(t, "06_offsets_negative", st(json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [-1, 4]}}).encode()))
    w(t, "07_offsets_reversed", st(json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [8, 0]}}).encode()))
    w(t, "08_offsets_beyond", st(json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 2**62]}}).encode()))
    dup = b'{"w": {"dtype":"F32","shape":[1],"data_offsets":[0,4]}, "w": {"dtype":"F32","shape":[1],"data_offsets":[0,4]}}'
    w(t, "09_duplicate_keys", st(dup))
    w(t, "10_shape_gigantic", st(json.dumps({"w": {"dtype": "F32", "shape": [2**60], "data_offsets": [0, 4]}}).encode()))
    w(t, "11_wrong_types", st(json.dumps({"w": {"dtype": 5, "shape": "big", "data_offsets": None}}).encode()))
    w(t, "12_truncated_json", st(b'{"w": {"dtype": "F32", '))
    w(t, "13_len_equals_body", st(b"{}"))


def varint(n: int) -> bytes:
    out = b""
    while True:
        b7 = n & 0x7F
        n >>= 7
        if n:
            out += bytes([b7 | 0x80])
        else:
            out += bytes([b7])
            return out


def field(num: int, wire: int) -> bytes:
    return varint((num << 3) | wire)


def onnx_seeds() -> None:
    t = "fuzz_onnx"
    w(t, "01_valid_min", field(1, 0) + varint(7))
    w(t, "02_varint_10_byte_overflow", field(1, 0) + b"\xff" * 10 + b"\x00")
    w(t, "03_wire7_reserved", field(2, 7) + b"\x00" * 8)
    w(t, "04_len_delim_huge", field(3, 2) + varint(2**62) + b"x")
    w(t, "05_truncated_varint", field(1, 0) + b"\x80")
    w(t, "06_field_huge", field(2**28, 0) + varint(1))
    w(t, "07_group_unbalanced", field(4, 3) + field(5, 3) + field(5, 4))
    w(t, "08_deep_groups", (field(1, 3) * 64) + b"\x00" * 8)
    w(t, "09_tag_zero", b"\x00" * 16)
    w(t, "10_ir_version_max_twice", (field(1, 0) + varint(U64MAX)) * 2)


def piper_json_seeds() -> None:
    t = "fuzz_piper_json"
    w(t, "01_deep_arrays", (("[" * 20000) + ("]" * 20000)).encode())
    w(t, "02_huge_string", json.dumps({"audio": {"sample_rate": 22050, "x": "A" * 500000}}).encode())
    w(t, "03_duplicate_keys", b'{"audio": {"sample_rate": 1}, "audio": {"sample_rate": 2}}')
    w(t, "04_wrong_types", b'{"audio": {"sample_rate": {"deep": [1, 2, 3]}}}')
    w(t, "05_numbers_huge", b'{"audio": {"sample_rate": 1e999}, "inference": {"noise_scale": -1e308}}')
    w(t, "06_invalid_utf8", b'{"audio": {"sample_rate": 22050}, "\xff\xfe": 1}')
    w(t, "07_empty", b"")
    w(t, "08_phones_huge", json.dumps({"phoneme_data": {f"p{i}": [1, 2, 3] for i in range(5000)}}).encode())


def sniff_seeds() -> None:
    t = "fuzz_sniff"
    lfh = (
        b"PK\x03\x04"
        + struct.pack("<HHH", 20, 0, 0)
        + b"\x00" * 12
        + struct.pack("<HH", 8, 8)
        + b"test.bin"
    )
    body = b"M" * 8
    eocd = b"PK\x05\x06" + struct.pack("<HHHHIHH", U16FF, U16FF, U16FF, U16FF, 0, 999, 22)
    w(t, "01_zip_eocd_count_lie", lfh + body + eocd)
    w(t, "02_zip_truncated_header", b"PK\x03\x04" + b"\x00" * 10)
    w(t, "03_zip64_marker", b"PK\x06\x06" + b"\x00" * 40)
    tar = bytearray(b"\x00" * 512)
    name = b"dir/escape.bin"
    tar[: len(name)] = name
    tar[124:135] = ("%011o" % 0o77777777777).encode()
    w(t, "04_tar_size_overflow", bytes(tar))
    w(t, "05_tar_truncated", bytes(tar)[:200])
    w(t, "06_plain_garbage", bytes(range(256)) * 4)
    w(t, "07_gguf_lie", gguf(kv_count=1, tensor_count=1) + b"\xff" * 64)
    w(t, "08_safetensors_lie", struct.pack("<Q", 2**40) + b"{}")
    w(
        t,
        "09_zip_filename_huge",
        b"PK\x03\x04"
        + struct.pack("<HHH", 20, 0, 0)
        + b"\x00" * 12
        + struct.pack("<HH", U16FF, U16FF)
        + b"A" * 32,
    )
    w(t, "10_empty", b"")
    w(
        t,
        "11_diffusers_layout",
        b"PK\x03\x04"
        + struct.pack("<HHH", 20, 0, 0)
        + b"\x00" * 12
        + struct.pack("<HH", 20, 20)
        + b"model_index.json"
        + b"{}",
    )


U16FF = 0xFFFF


def registry_json_seeds() -> None:
    t = "fuzz_registry_json"
    w(t, "01_empty", b"")
    w(t, "02_wrong_top_type", b"[1, 2, 3]")
    w(
        t,
        "03_duplicate_ids",
        b'{"formats": [{"id": "gguf", "magic": "GGUF", "offset": 0, "exts": ["gguf"]}, {"id": "gguf", "magic": "GGUF", "offset": 0, "exts": ["gguf"]}]}',
    )
    w(t, "04_huge_numbers", b'{"formats": [{"id": "x", "magic": "M", "offset": 1e999, "exts": ["x"], "max_meta": 1e999}]}')
    w(t, "05_rules_unknown_fields", b'{"packs": [{"id": "p", "rules": [{"id": "r", "when": {"path_contains": "../../"}, "emit": ["cross"], "confidence": 2.0}]}]}')
    w(t, "06_rules_confidence_string", b'{"packs": [{"id": "p", "rules": [{"id": "r", "when": {}, "emit": [], "confidence": "high"}]}]}')
    w(t, "07_deep_nesting", (('{"a":' * 8000) + "1" + ("}" * 8000)).encode())
    w(t, "08_duplicate_keys", b'{"formats": [], "formats": [{"id": "dup", "magic": "D", "offset": 0, "exts": []}]}')


def ecosystem_json_seeds() -> None:
    t = "fuzz_ecosystem_json"
    w(t, "01_unknown_role", b'{"tools": [{"tool": "t", "display_name": "T", "folders": [{"folder": "x", "roles": ["not-a-role"]}]}]}')
    w(t, "02_duplicate_tool", b'{"tools": [{"tool": "t", "display_name": "T"}, {"tool": "t", "display_name": "T2"}]}')
    w(t, "03_traversal_folder", b'{"tools": [{"tool": "t", "display_name": "T", "folders": [{"folder": "../escape", "roles": []}]}]}')
    w(t, "04_backslash_folder", b'{"tools": [{"tool": "t", "display_name": "T", "folders": [{"folder": "a\\b", "roles": []}]}]}')
    w(t, "05_abs_folder", b'{"tools": [{"tool": "t", "display_name": "T", "folders": [{"folder": "/etc", "roles": []}]}]}')
    w(t, "06_huge_folder_name", json.dumps({"tools": [{"tool": "t", "display_name": "T", "folders": [{"folder": "A" * 10_000, "roles": []}]}]}).encode())
    w(t, "07_wrong_types", b'{"tools": [{"tool": 5, "display_name": null, "folders": "all"}]}')
    w(t, "08_empty_tools", b'{"tools": []}')


def folders_seeds() -> None:
    t = "fuzz_folders"
    w(t, "01_huge_diffusers_keys", json.dumps({"_class_name": "FluxPipeline", "architectures": ["k" * 64] * 4000}).encode())
    w(t, "02_tokenizer_huge_vocab", json.dumps({"model": {"type": "BPE", "vocab": {f"tok{i}": i for i in range(30000)}}}).encode())
    w(t, "03_front_matter_hostile", b'---\nlicense: "../../etc/passwd"\nbase_model: [[[1]]]\ntags: ' + b"A" * 200000 + b"\n---\n# card\n")
    w(t, "04_front_matter_no_end", b"---\nlicense: apache-2.0\ntags: [a, b]\n")
    w(t, "05_config_wrong_types", b'{"_class_name": 42, "architectures": {"a": 1}, "num_layers": "many"}')
    w(t, "06_config_null_bytes", b'{"_class_name": "X\x00Y", "architectures": ["A\x00B"]}')
    w(t, "07_tokenizer_template", json.dumps({"chat_template": "{% for x in $HOME %}{{ self.__init__ }}{% endfor %}"}).encode())
    w(t, "08_empty", b"")
    w(t, "09_bom_and_utf16", b"\xff\xfe{" + "{".encode("utf-16-le"))
    w(t, "10_deep_json", (('{"a":' * 30000) + "1" + ("}" * 30000)).encode())


def nxu_seeds() -> None:
    """`.nxu` updates (roadmap NT-02): safetensors with a canonical header and a
    `__metadata__.nxu` manifest. None carries a valid signature; each is
    malformed along one axis so the parser's early checks are all reached."""
    t = "fuzz_nxu_file"
    manifest = {
        "alpha_milli": 4000,
        "base": {"arch": "llama", "params": 1000, "sha256": "ab" * 32},
        "body_sha256": "00" * 32,
        "expires_at": 1_800_086_400,
        "issued_at": 1_800_000_000,
        "kind": "lora_delta",
        "parent": None,
        "peer": "11" * 32,
        "rank": 2,
        "sig": "22" * 64,
        "stats": {"clip_norm_milli": 0, "dp_epsilon_milli": None, "rows": 1, "steps": 1},
        "targets": ["model.layers.0.self_attn.q_proj.weight"],
        "v": 1,
    }

    def canon(v) -> str:
        return json.dumps(v, sort_keys=True, separators=(",", ":"))

    def nxu(man, tensors=None, data=b"", pad=True) -> bytes:
        tensors = tensors if tensors is not None else {
            "model.layers.0.self_attn.q_proj.lora_A.weight": {"data_offsets": [0, 96], "dtype": "F32", "shape": [2, 12]},
            "model.layers.0.self_attn.q_proj.lora_B.weight": {"data_offsets": [96, 224], "dtype": "F32", "shape": [16, 2]},
        }
        h = dict(tensors)
        h["__metadata__"] = {"nxu": man if isinstance(man, str) else canon(man)}
        hb = canon(h).encode()
        if pad:
            hb += b" " * ((8 - len(hb) % 8) % 8)
        return struct.pack("<Q", len(hb)) + hb + data

    body = b"\x00" * 224
    w(t, "01_bad_signature", nxu(manifest, data=body))
    w(t, "02_truncated_body", nxu(manifest, data=body[:100]))
    w(t, "03_header_len_u64max", struct.pack("<Q", U64MAX) + b"{}")
    w(t, "04_float_in_manifest", nxu(canon(manifest).replace('"rank":2', '"rank":2.5'), data=body))
    w(t, "05_duplicate_key", nxu(canon(manifest).replace('"v":1', '"v":1,"v":1'), data=body))
    w(t, "06_unknown_field", nxu(dict(manifest, extra=1), data=body))
    w(t, "07_rank_huge", nxu(dict(manifest, rank=U32MAX), data=body))
    w(t, "08_overlapping_offsets", nxu(manifest, tensors={
        "model.layers.0.self_attn.q_proj.lora_A.weight": {"data_offsets": [0, 96], "dtype": "F32", "shape": [2, 12]},
        "model.layers.0.self_attn.q_proj.lora_B.weight": {"data_offsets": [64, 192], "dtype": "F32", "shape": [16, 2]},
    }, data=body))
    w(t, "09_shape_overflow", nxu(manifest, tensors={
        "model.layers.0.self_attn.q_proj.lora_A.weight": {"data_offsets": [0, 96], "dtype": "F32", "shape": [U64MAX, U64MAX]},
    }, data=body))
    w(t, "10_deep_manifest", nxu('{"a":' * 64 + "1" + "}" * 64, data=body))
    w(t, "11_embedding_target", nxu(dict(manifest, targets=["model.embed_tokens.weight"]), data=body))
    w(t, "12_whitespace_header", nxu(manifest, data=body).replace(b'{"', b'{ "', 1))
    w(t, "13_traversal_name", nxu(manifest, tensors={
        "../../etc/passwd.lora_A.weight": {"data_offsets": [0, 96], "dtype": "F32", "shape": [2, 12]},
    }, data=body))
    w(t, "14_empty", b"")
    t = "fuzz_nxu_signed"
    # Layout: rank, out, in, flags, alpha, then little-endian f32 values.
    small = struct.pack("<" + "f" * 64, *[((i % 7) - 3) * 0.001 for i in range(64)])
    w(t, "01_small_valid", bytes([1, 15, 11, 0, 3]) + small)
    w(t, "02_base_shape_mismatch", bytes([1, 15, 11, 2, 3]) + small)
    w(t, "03_f16_b_big_norm_base", bytes([3, 7, 7, 5, 200]) + small)
    w(t, "04_nan_and_inf", bytes([0, 3, 3, 0, 1]) + struct.pack("<4f", float("nan"), float("inf"), -float("inf"), 1e30))
    w(t, "05_median_with_reference", bytes([1, 15, 11, 0x4C, 3]) + small)
    w(t, "06_krum", bytes([1, 15, 11, 0x14, 3]) + small)


def nxz_seeds() -> None:
    """`.nxz` compressed updates (roadmap NT-13): header "NXZ1", codec, stride,
    reserved u16, u64 length, SHA-256, [previous SHA-256], zlib stream. Each
    seed breaks one axis so every early check is reached."""
    import hashlib
    import zlib

    t = "fuzz_nxz"
    body = bytes(range(256)) * 4

    def shuffled(data: bytes, stride: int) -> bytes:
        g = len(data) // stride
        out = bytearray()
        for p in range(stride):
            out += bytes(data[i * stride + p] for i in range(g))
        return bytes(out) + data[g * stride:]

    def nxz(codec=1, stride=2, length=None, digest=None, prev=None, stream=None, reserved=0):
        length = len(body) if length is None else length
        digest = hashlib.sha256(body).digest() if digest is None else digest
        stream = zlib.compress(shuffled(body, stride if stride in (1, 2, 4) else 1), 9) if stream is None else stream
        head = b"NXZ1" + bytes([codec, stride]) + struct.pack("<HQ", reserved, length) + digest
        return head + (prev or b"") + stream

    w(t, "01_valid_shuffle", nxz())
    w(t, "02_bad_magic", b"NXZ0" + nxz()[4:])
    w(t, "03_unknown_codec", nxz(codec=9))
    w(t, "04_bad_stride", nxz(stride=3))
    w(t, "05_reserved_set", nxz(reserved=1))
    w(t, "06_length_u64max", nxz(length=U64MAX))
    w(t, "07_length_too_small", nxz(length=10))
    w(t, "08_wrong_hash", nxz(digest=b"\x00" * 32))
    w(t, "09_truncated_stream", nxz()[:60])
    w(t, "10_trailing_bytes", nxz() + b"junk")
    w(t, "11_bomb_small_declared", nxz(length=64, stream=zlib.compress(b"\x00" * (1 << 20), 9)))
    w(t, "12_delta_unknown_previous", nxz(codec=2, prev=b"\x11" * 32))
    w(t, "13_header_only", nxz()[:48])
    w(t, "14_empty", b"")


def stun_seeds() -> None:
    """NEXUS STUN codec and responder (peer swarm plan SWM-1)."""
    import struct
    import zlib

    t = "fuzz_stun"
    cookie = 0x2112A442
    txid = bytes(range(12))

    def msg(mtype: int, attrs: bytes, fingerprint: bool = False) -> bytes:
        body = attrs
        if fingerprint:
            hdr = struct.pack(">HHI", mtype, len(body) + 8, cookie) + txid
            crc = zlib.crc32(hdr + body) ^ 0x5354554E
            body += struct.pack(">HHI", 0x8028, 4, crc)
        return struct.pack(">HHI", mtype, len(body), cookie) + txid + body

    def attr(atype: int, value: bytes) -> bytes:
        pad = (-len(value)) % 4
        return struct.pack(">HH", atype, len(value)) + value + b"\0" * pad

    w(t, "01_binding_bare", msg(0x0001, b""))
    w(t, "02_binding_nexus", msg(0x0001, attr(0x8022, b"nexus-swarm/1"), True))
    xma = struct.pack(">BBH", 0, 1, 40000 ^ (cookie >> 16)) + struct.pack(">I", 0xCB007105 ^ cookie)
    w(t, "03_success_v4", msg(0x0101, attr(0x0020, xma), True))
    w(t, "04_error_420", msg(0x0111, attr(0x0009, b"\0\0\x04\x14bad")))
    w(t, "05_unknown_required", msg(0x0001, attr(0x0024, b"\x6e\0\x01\xff"), True))
    w(t, "06_indication", msg(0x0011, b""))
    w(t, "07_bad_length", msg(0x0001, b"")[:2] + b"\0\x40" + msg(0x0001, b"")[4:])
    w(t, "08_truncated_attr", msg(0x0001, struct.pack(">HH", 0x8022, 64)))
    w(t, "09_attr_after_fingerprint", msg(0x0001, b"", True) + attr(0x8022, b""))
    w(t, "10_not_stun", b"GET / HTTP/1.1\r\n\r\n")
    w(t, "11_empty", b"")


def nxn_seeds() -> None:
    """`.nxn` v1 profiles (NNS-6, OGEC-13). Mode byte 0: raw file bytes (the
    fuzz target cannot be given a valid signature from here, so these reach
    the pre-signature checks). Mode byte 1: [flags][count] then per section
    [kind][len u16][body]; the target signs them with a throwaway key so the
    checks after the signature run."""
    t = "fuzz_nxn"
    magic = b"NXN\x01\0\0\0\0"
    head = magic + struct.pack("<HHI", 1, 0, 1) + b"\xab" * 32 + b"\0" * 16 + struct.pack("<I", 2)
    w(t, "01_raw_truncated_header", b"\0" + head)
    w(t, "02_raw_bad_magic", b"\0" + b"NXM" + head[3:] + b"\0" * 64)
    w(t, "03_raw_huge_section_count", b"\0" + head[:64] + struct.pack("<I", 0xFFFFFFFF) + b"\0" * 60)

    def sec(kind: int, body: bytes) -> bytes:
        return bytes([kind]) + struct.pack("<H", len(body)) + body

    def thresholds(n: int, rows: int, keep: float = 0.5, kind: int = 1, reserved: bytes = b"\0\0\0") -> bytes:
        fixed = struct.pack("<IffI", 1, 0.01, 0.9, 64) + bytes([kind]) + reserved + struct.pack("<fIII", keep, 10794, 11000, n)
        return fixed + b"".join(struct.pack("<Iff", i, 0.5, 0.5) for i in range(rows))

    w(t, "04_gate_valid", b"\x01" + bytes([1, 0]) + sec(2, thresholds(2, 2)))
    w(t, "05_gate_layer_count_lie", b"\x01" + bytes([1, 0]) + sec(2, thresholds(0xFFFFFFFF, 1)))
    w(t, "06_gate_nan_keep", b"\x01" + bytes([1, 0]) + sec(2, thresholds(1, 1, keep=float("nan"))))
    w(t, "07_gate_reserved_set", b"\x01" + bytes([1, 0]) + sec(2, thresholds(1, 1, reserved=b"\x01\0\0")))
    w(t, "08_flag_without_section", b"\x01" + bytes([3, 0]) + sec(2, thresholds(1, 1)))
    w(t, "09_efferent_record", b"\x01" + bytes([2, 0]) + sec(7, bytes([4, 2]) + b"\0" * 30))
    w(t, "10_efferent_short", b"\x01" + bytes([2, 0]) + sec(7, b"\x04"))
    w(t, "11_two_sections_one_unknown", b"\x01" + bytes([1, 1]) + sec(2, thresholds(1, 1)) + sec(8, b"x" * 40))
    w(t, "12_empty", b"")


def main() -> None:
    gguf_header_seeds()
    gguf_tensor_seeds()
    safetensors_seeds()
    onnx_seeds()
    piper_json_seeds()
    sniff_seeds()
    registry_json_seeds()
    ecosystem_json_seeds()
    folders_seeds()
    nxu_seeds()
    nxz_seeds()
    nxn_seeds()
    stun_seeds()
    total = sum(1 for p in ROOT.rglob("*") if p.is_file())
    print(f"corpus files: {total}")
    for d in sorted(p for p in ROOT.iterdir() if p.is_dir()):
        print(f"  {d.name}: {len(list(d.iterdir()))}")


if __name__ == "__main__":
    main()
