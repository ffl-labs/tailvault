-- Applied right after migration 0008 (trash).
INSERT INTO trash_secrets(id,path,kind,current_version,created_at,origin,created_by,deleted_at,deleted_by,removed_entries_json)
  VALUES ('sec_fixture05','fixture/example/trashed','api_key',1,1700000016000000000,'operator','op_fixture01',1700007000000000000,'op_fixture01','[{"list":"use.paths","entry":"fixture/example/trashed","tier":"immediate","profile":"fixture-profile","policy_version":2}]');
INSERT INTO trash_secret_versions(secret_id,version,key_id,dek_wrapped,nonce,ciphertext,aad_hash,created_by,created_at,status,fingerprint,approval_id,aad_version,writer_profile)
  VALUES ('sec_fixture05',1,'key-fixture',x'dead',x'beef',x'cafe',x'f00d','op_fixture01',1700000016000000000,'active','fp-secret-fixture-trash','',1,'');
