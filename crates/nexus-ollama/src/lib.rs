// =============================================================================
// File: crates/nexus-ollama/src/lib.rs
// Purpose: Track 2 Unified Model Ingestion (Ollama local store, GGUF v2/v3,
//          HuggingFace `.safetensors` single/sharded) and `.nexus` v1 Binary
//          Container Compiler (`nexus-ollama`).
// Inputs/Outputs: Reads untrusted model manifests, GGUF blobs, and safetensors
//                 checkpoints; emits 64-byte-aligned `.nexus` v1 binary files.
// Trust Boundaries: Untrusted filesystem model stores, OCI manifests, SHA-256
//                   digests, GGUF headers, safetensors JSON headers, `.nexus` files.
// Security Controls:
//   - NIST SP 800-53 SI-10 (Information Input Validation) & SC-13 (FIPS 180-4).
//   - NIST SP 800-218 PW.4 (Memory Safe Systems Programming).
//   - OWASP ASVS L2 V5.1 / V12.3 (Path Traversal prevention).
//   - CWE-22 (Path Traversal), CWE-125 (OOB Read), CWE-190 (Integer Overflow),
//     CWE-400 (Resource Exhaustion), CWE-369 (Divide By Zero).
// Dependencies: `nexus-ternary-kernels`, `memmap2`, `serde`, `serde_json`,
//               `sha2`, `hex`, `thiserror`, `clap`.
// =============================================================================

//! `nexus-ollama`: unified model ingestion (Ollama local stores, GGUF v2/v3 with
//! 21 GGML dequantizers, HuggingFace `.safetensors`) and `.nexus` v1 binary
//! container compiler supporting Dense Transformers, Sparse MoE, and Mamba/SSM
//! & Hybrid architectures.
// Style lints allowed crate-wide (decided 2026-12-19 when CI clippy became blocking):
// - needless_range_loop: kernel and tensor loops index several arrays with one counter; iterator zips read worse.
// - neg_cmp_op_on_partial_ord: `!(a > b)` is used on purpose so NaN takes the safe branch.
// - result_large_err / large_enum_variant: error and route enums are built once per request, not in hot loops.
#![allow(
    clippy::needless_range_loop,
    clippy::neg_cmp_op_on_partial_ord,
    clippy::result_large_err,
    clippy::large_enum_variant
)]

pub mod arch;
pub mod auto_throttle;
pub mod bench_metrics;
pub mod big_model;
/// Checks the character map of SentencePiece unigram tokenizers.
pub mod charsmap;
pub mod compile_nxm_v2;
pub mod compiler;
pub mod composite_sbom;
pub mod composite_v21;
pub mod drive_health;
pub mod energy;
pub mod gpu_telemetry;
pub mod hot_cache;
pub mod integrity_watch;
pub mod iq_dequant;
pub mod mac_memory;
pub mod memory_limit;
pub mod moe_engram_converter;
pub mod paging_guard;
pub(crate) mod par_encode;
mod repack;
pub mod resource_monitor;
pub mod stall_probe;
pub mod storage_guard;
pub mod write_guard;

// D31 (UNX-CMP-12): the runtime licence manifest builder is re-exported from
// the crate root so the runtime/API can serve it without touching module paths.
pub use composite_v21::{
    license_aggregate_of, runtime_license_manifest, runtime_scope_for_role,
    union_component_licenses, ComponentLicense, ComponentSource, LicenseAggregate,
    RuntimeLicenseManifest, RuntimeLicenseManifestUnit, MAX_RUNTIME_LICENSE_MANIFEST_UNITS,
};
pub mod container;
pub mod crypto_p256_jcs;
pub mod dbrt;
pub mod dbrt_moe;
pub mod direct;
pub mod encoder;
pub mod error;
pub mod gemma3n_audio;
pub mod ggml_ternary_bridge;
pub mod gguf;
pub mod licence_pool;
pub mod llamafile;
pub mod lmstudio;
pub mod native_weights;
pub mod nexus_format;
pub mod nfl_formats;
pub mod nxm_dbrt_segments;
/// Fourth mode CAP-028: per-segment, per-page AES-256-GCM envelopes for `.nxm` v2 (opt-in).
pub mod nxm_segment_crypto;
pub mod ollama;
pub(crate) mod onnx_weights;
#[doc(hidden)]
pub use onnx_weights::fuzz_onnx_weights;
pub mod prequant;
pub mod quant;
pub mod safetensors;
pub mod safetensors_nx;
pub mod spm;
pub mod synth;
pub mod universal;

pub use arch::{
    canonicalize_tensor_name, classify_gguf, classify_safetensors, gguf_embedding_spec,
    is_sensitive_tensor, AltUpSpec, ArchitectureConfig, AudioSpec, EmbeddingSpec, GatedDeltaSpec,
    LayerDescriptor, LayerKind, MlaSpec, ModelArchitectureKind, MoeRouting, VisionSpec,
    DECODER_RANK_HEAD, NATIVE_EMBEDDING_FAMILIES, SUPPORTED_AUDIO_PROJECTORS,
};
pub use compile_nxm_v2::{
    assert_extension_is_nxm, compile_gguf_to_nxm_v2, compile_safetensors_to_nxm_v2, parse_nxm_v2,
    reject_input_output_alias, verify_nxm_v2_preimage_sha256, FidelityEntry, NxMCompileReport,
    NxmTensorSlot, DEFAULT_MAX_NXM_V2_BYTES, TEST_CONSTANTS,
};
pub use compiler::{
    audio_spec_from_mmproj, compile_auto, compile_auto_format, compile_gguf,
    compile_gguf_with_mmproj, compile_ollama_model, compile_safetensors, expected_audio_tensors,
    expected_gemma3_vision_tensors, expected_vision_tensors, validate_mmproj,
    verify_written_container, vision_spec_from_mmproj, CompileOptions, QuantPolicy,
};
pub use container::{
    open_container, sniff_container_file, sniff_container_magic, ContainerKind, OpenedContainer,
    DEFAULT_MAX_NXM_BYTES,
};
pub use dbrt::{
    open_dbrt, parse_dbrt_header, write_dbrt, write_nexus, DbrtHeader, DbrtModel, DbrtWriteReport,
    DBRT_MAGIC, DBRT_NEXUS_KIND,
};
pub use direct::{
    direct_source_files, open_direct, open_gguf_direct, open_gguf_direct_with_native,
    open_nxdb_parts_direct, open_nxdb_parts_direct_with_native,
    open_nxdb_parts_direct_with_projector, open_ollama_direct, open_safetensors_direct,
    planned_copy_bytes, sibling_mmproj, sniff_direct_source, DirectLoadOptions, DirectSourceKind,
    NxdbParts,
};
pub use encoder::{
    classify_encoder_gguf, encoder_spec_from_gguf, expected_encoder_tensors, EncoderSpec, RankHead,
    RANK_HEAD_ACTIVATIONS, SUPPORTED_ENCODER_FAMILIES,
};
pub use error::{Error, Result};
pub use ggml_ternary_bridge::{
    describe_encoding, transcode_ggml_ternary_to_nexus, transcode_nexus_to_ggml_ternary,
    BridgeFidelityReport, EncodingDescriptor, EncodingSizeClass,
};
pub use gguf::{GgufFile, GgufTensorInfo, GgufValue};
pub use lmstudio::{discover_lmstudio_dir, list_lmstudio_models, LmStudioKind, LmStudioModel};
pub use native_weights::{CopyPlan, NativeWeights};
pub use nexus_format::{
    ConversionReport, DirectRegion, DirectRegionData, HardwareProfileHint, LayerConversionMetrics,
    LowBitKind, NexusFile, NexusHeader, NexusManifest, NexusSourceInfo, NexusTensorDtype,
    NexusTensorEntry, NexusTokenizer, PayloadVerification, NEXUS_ALIGNMENT, NEXUS_FORMAT_VERSION,
    NEXUS_HEADER_SIZE, NEXUS_MAGIC,
};
pub use ollama::{
    discover_models_dir, list_ollama_models, list_unavailable_ollama_models, parse_ollama_manifest,
    resolve_blob_path, resolve_ollama_model, validate_sha256_digest, verify_file_sha256, OciLayer,
    OciManifest, OllamaModelEntry, UnavailableKind, UnavailableOllamaModel,
};
pub use quant::{
    dequantize, f16_to_f32, f32_to_f16, quantize_q4_0, quantize_q8_0, quantize_tq1_0,
    quantize_tq2_0, GgmlType,
};
pub use safetensors::{SafetensorsModel, SafetensorsTensorInfo};
pub use safetensors_nx::{
    carve_submodel_cells, compile_ffn_to_cell_major, compute_cells_merkle_root,
    compute_concept_centroid, compute_neural_raid_xor_parity, execute_cell_major_swiglu,
    execute_matryoshka_fractional_cell, fwht_in_place_normalized, is_safetensors_nx_page_aligned,
    pack_zbs_sparse_ternary, recover_corrupted_cell_from_raid_parity, route_cell_major_cells,
    unpack_zbs_sparse_ternary, write_safetensors_nx_page_aligned, CellAllocationTable,
    CellMajorMicroCell, CellRoutingPlan, DeterminedCatSizeReport, ModelGrowthEvent, NxmV2Container,
    SafetensorsNxEntry, SuperWeightEntry, ThreeTierWaterfallCache, WaterfallTier,
    ZbsSparseTernaryBlock, CONCEPT_CENTROID_DIM, NXM_V2_MAGIC, SAFETENSORS_NX_PAGE_ALIGNMENT,
};
pub use synth::{
    build_synthetic_deepseek2_gguf, build_synthetic_deepseek2_packed_gguf,
    build_synthetic_gemma4_moe_gguf, build_synthetic_hybrid_safetensors,
    build_synthetic_lowbit_gguf, build_synthetic_mamba_safetensors,
    build_synthetic_moe_safetensors, build_synthetic_ollama_store, build_synthetic_packed_moe_gguf,
    build_synthetic_qwen35_gguf, build_synthetic_transformer_gguf, build_synthetic_variant_gguf,
};
pub use universal::{
    compute_nxm_segments_root, sniff_universal_container_magic,
    wrap_nexus_v1_into_nxm_v2_streaming, NxmV2Opened, OutputContainerFormat, UniversalContainer,
    UniversalContainerKind, MAX_NXM_METADATA_SEGMENT_BYTES, NXM_COMPILED_MERKLE_SCHEME,
};
