fn main() {
    let manifest = tauri_build::AppManifest::new().commands(&[
        "studio_status",
        "studio_load_fountain",
        "studio_get_document",
        "studio_upsert_title",
        "studio_insert_block",
        "studio_update_block",
        "studio_move_block",
        "studio_delete_block",
        "studio_validate",
        "studio_sync_export_snapshot",
        "studio_sync_export_updates",
        "studio_sync_import",
        "studio_history_frontiers",
        "studio_history_checkout",
        "studio_export_pdf",
        "studio_export_interchange",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
        .expect("Studio capability validation failed");
}
