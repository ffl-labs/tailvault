-- Applied right after migration 0002 (agent-written secrets).
INSERT INTO secrets(id,path,kind,current_version,created_at,origin,created_by) VALUES ('sec_fixture03','fixture/example/agent-written','generic',0,1700000012000000000,'agent','ag_fixture01');
INSERT INTO secret_versions(secret_id,version,key_id,dek_wrapped,nonce,ciphertext,aad_hash,created_by,created_at,status,fingerprint,approval_id)
  VALUES ('sec_fixture03',1,'key-fixture',x'dead',x'beef',x'cafe',x'f00d','ag_fixture01',1700000012000000000,'pending_activation','fp-secret-fixture','apr_fixture01');
