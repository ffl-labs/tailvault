-- Applied right after migration 0004 (AAD v2: aad_version, writer_profile).
INSERT INTO secrets(id,path,kind,current_version,created_at,origin,created_by) VALUES ('sec_fixture04','fixture/example/aad-v2','generic',1,1700000014000000000,'agent','ag_fixture01');
INSERT INTO secret_versions(secret_id,version,key_id,dek_wrapped,nonce,ciphertext,aad_hash,created_by,created_at,status,fingerprint,approval_id,aad_version,writer_profile)
  VALUES ('sec_fixture04',1,'key-fixture',x'dead',x'beef',x'cafe',x'f00d','ag_fixture01',1700000014000000000,'active','fp-secret-fixture-v2','',2,'fixture-profile');
