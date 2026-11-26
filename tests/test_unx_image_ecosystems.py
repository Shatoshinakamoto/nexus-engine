# tests/test_unx_image_ecosystems.py — UNX-TAX-09 conformance (standard library only).
# The image-ecosystem tables must only reference role ids from the UNX-TAX-03
# role registry and base: ids from the base-group registry, must cover every
# Civitai model type and ComfyUI folder verified from the primary sources on
# 2026-11-26, and must keep the privacy rule for producer-metadata keys.
import json
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECO = json.load(open(os.path.join(ROOT, "registry", "unx-image-ecosystems.json")))
ROLES = json.load(open(os.path.join(ROOT, "registry", "unx-features-and-roles.json")))
BASES = json.load(open(os.path.join(ROOT, "registry", "unx-license-flags.json")))
SCHEMA = json.load(open(os.path.join(ROOT, "registry", "schemas", "unx-image-ecosystems.schema.json")))

ROLE_IDS = {r["id"] for r in ROLES["roles"]}
BASE_IDS = set(BASES["base_groups"])

# The Civitai model types verified from src/shared/constants/model-type.constants.ts
# (branch main, 2026-11-26): selectable and retired-but-valid.
VERIFIED_CIVITAI_TYPES = {
    "Checkpoint", "LORA", "LoCon", "DoRA", "TextualInversion", "Hypernetwork",
    "Controlnet", "VAE", "Upscaler", "MotionModule", "TextEncoder", "CLIP",
    "UNet", "CLIPVision", "Detection", "LLM", "VisionLanguage",
    "AestheticGradient", "Other", "Poses", "Wildcards", "Workflows", "ComfyWorkflows",
}
NOT_MODEL_WEIGHTS = {"Poses", "Wildcards", "Workflows", "ComfyWorkflows"}

# The folder keys verified from ComfyUI folder_paths.py (branch master, 2026-11-26).
VERIFIED_COMFY_FOLDERS = {
    "checkpoints", "configs", "loras", "vae", "text_encoders", "diffusion_models",
    "clip_vision", "style_models", "embeddings", "diffusers", "vae_approx",
    "controlnet", "gligen", "upscale_models", "latent_upscale_models",
    "custom_nodes", "datasets", "hypernetworks", "photomaker", "classifiers",
    "model_patches", "audio_encoders", "background_removal", "frame_interpolation",
    "geometry_estimation", "optical_flow", "detection",
}


class TestImageEcosystems(unittest.TestCase):
    def test_every_referenced_role_is_in_the_role_registry(self):
        for t in ECO["civitai_model_types"]:
            for r in t["roles"]:
                self.assertIn(r, ROLE_IDS, f"site type {t['site_type']} -> unknown role {r}")
        for f in ECO["comfyui_folders"]:
            for r in f["roles"]:
                self.assertIn(r, ROLE_IDS, f"folder {f['folder']} -> unknown role {r}")

    def test_every_base_id_is_in_the_base_group_registry(self):
        cm = ECO["civitai_base_models"]
        self.assertIn(cm["fallback"], BASE_IDS)
        self.assertEqual(cm["fallback"], "base:unknown")
        for name, base in cm["names"].items():
            self.assertIn(base, BASE_IDS, f"base-model {name} -> unknown {base}")

    def test_all_verified_civitai_types_are_covered(self):
        types = {t["site_type"]: t for t in ECO["civitai_model_types"]}
        self.assertEqual(set(types.keys()), VERIFIED_CIVITAI_TYPES)
        for t in NOT_MODEL_WEIGHTS:
            self.assertFalse(types[t]["weights"], f"{t} is not model weights")
        for t in VERIFIED_CIVITAI_TYPES - NOT_MODEL_WEIGHTS:
            self.assertTrue(types[t]["weights"], f"{t} is model weights")
        # The page's role mappings.
        self.assertEqual(types["Checkpoint"]["roles"], ["checkpoint-bundle"])
        self.assertEqual(types["DoRA"]["roles"], ["lora"])
        self.assertEqual(types["UNet"]["roles"], ["denoiser-unet", "denoiser-dit"])
        self.assertEqual(types["LLM"]["roles"], ["llm"])

    def test_all_verified_comfyui_folders_are_covered(self):
        folders = {f["folder"]: f for f in ECO["comfyui_folders"]}
        self.assertEqual(set(folders.keys()), VERIFIED_COMFY_FOLDERS)
        self.assertEqual(folders["loras"]["roles"], ["lora"])
        self.assertEqual(folders["controlnet"]["roles"], ["controlnet", "t2i-adapter"])
        self.assertEqual(folders["embeddings"]["roles"], ["textual-inversion"])
        self.assertEqual(folders["configs"]["roles"], [], "configs holds no weights")
        self.assertEqual(folders["custom_nodes"]["roles"], [], "custom_nodes is code")
        self.assertFalse(folders["configs"]["weights"])
        self.assertFalse(folders["custom_nodes"]["weights"])

    def test_base_model_names_map_only_seeded_families(self):
        cm = ECO["civitai_base_models"]
        self.assertEqual(cm["names"]["SD 1.5"], "base:sd1.5")
        self.assertEqual(cm["names"]["SDXL 1.0"], "base:sdxl")
        self.assertEqual(cm["names"]["Flux.1 D"], "base:flux.1-dev")
        self.assertEqual(cm["names"]["Flux.1 S"], "base:flux.1-schnell")
        self.assertEqual(cm["names"]["SD 3.5"], "base:sd3.5")
        self.assertEqual(cm["names"]["SD 2.1"], "base:sd2.1")
        # Unseeded site names are not mapped; the note says so.
        self.assertNotIn("Pony", cm["names"])
        self.assertIn("Pony", cm["note"])

    def test_metadata_key_privacy_rules(self):
        keys = {k["key"]: k for k in ECO["modelspec_keys"]}
        for k in ("ss_tag_frequency", "ss_dataset_dirs", "ss_datasets", "ss_sd_model_name"):
            self.assertEqual(keys[k]["field"], "withheld", f"{k} must be withheld")
            self.assertEqual(keys[k]["trust"], "none")
        self.assertEqual(keys["modelspec.thumbnail"]["field"], "excluded")
        self.assertIn("never decoded", keys["modelspec.thumbnail"]["note"])
        self.assertEqual(keys["modelspec.resolution"]["field"], "usage.native_resolution")
        self.assertEqual(keys["modelspec.prediction_type"]["field"], "usage.prediction_type")
        self.assertIn("numeric", keys["ss_network_dim"]["note"])
        self.assertEqual(keys["modelspec.merged_from"]["field"], "architecture.derived_from")

    def test_schema_file_matches_the_data(self):
        self.assertEqual(SCHEMA["properties"]["civitai_model_types"]["minItems"], 23)
        self.assertEqual(SCHEMA["properties"]["comfyui_folders"]["minItems"], 27)
        self.assertEqual(SCHEMA["properties"]["modelspec_keys"]["minItems"], 20)
        self.assertEqual(ECO["schema_version"], 1)
        self.assertEqual(ECO["task_id"], "UNX-TAX-09")

    def test_tag_record_schema_carries_the_usage_block(self):
        with open(os.path.join(ROOT, "registry", "schemas", "unx-tag-record.schema.json")) as f:
            tr = json.load(f)
        usage = tr["properties"]["usage"]
        self.assertEqual(usage["properties"]["trigger_words"]["maxItems"], 16)
        self.assertEqual(usage["properties"]["recommended"]["maxItems"], 16)


if __name__ == "__main__":
    unittest.main()
