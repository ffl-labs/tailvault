-- Applied right after migration 0007 (secret move grace aliases).
INSERT INTO secret_aliases(old_path,secret_id,moved_by,created_at,expires_at) VALUES ('fixture/example/old-api-key','sec_fixture01','op_fixture01',1700006000000000000,1700610800000000000);
