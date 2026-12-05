# Notes for 2026-12-05_154231Z_runtime-ogec_b4050fc

## 2026-12-05 15:52 UTC

1183 passed, 4 failed, 7 ignored. None caused by OGEC-9 (which adds only ogec_video.rs and an example). Three fail the same way on origin/main 69cf62b9 without the OGEC-9 commits (checked in a separate worktree): desktop_tasks_server::desktop_tasks_cover_slices_gpu_updates_and_media (200 vs 422), direct_load::links_leading_outside_the_models_folder_are_not_listed, runtime_integration::serving_supervisor::unsafe_programs_and_disabled_supervisor_are_refused (link.sh not refused); the last two involve symlink refusal and may depend on running as root. mpi_inject_http::inject_route_refuses_pictures_it_cannot_use (404 vs 400) passed on main and 3 of 3 re-runs here: a timing race under full-suite load. All 3 ogec_video tests pass.
