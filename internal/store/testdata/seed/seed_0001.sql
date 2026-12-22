-- Synthetic fixture data applied right after migration 0001 (schema v1).
-- Everything here is fake: RFC 2606 / RFC 5737 style names, placeholder bytes.
INSERT INTO operators(id,tailscale_login,created_at) VALUES ('op_fixture01','operator@example.invalid',1700000000000000000);
INSERT INTO passkeys(id,operator_id,credential_id,public_key,sign_count,name,created_at) VALUES ('pk_fixture01','op_fixture01',x'0102030405',x'06070809',3,'fixture key',1700000001000000000);
INSERT INTO profiles(id,name,policy_version) VALUES ('prof_fixture01','fixture-profile',1);
INSERT INTO agents(id,profile_id,name,node_id,node_name,tags_json,pubkey_ed25519,fingerprint,status,enrolled_by,created_at)
  VALUES ('ag_fixture01','prof_fixture01','fixture-agent','node-fixture01','host-a.example.invalid','["tag:fixture"]',x'aa00aa00','fp-fixture-0001','active','op_fixture01',1700000002000000000);
INSERT INTO sessions(id_hash,kind,principal_id,node_id,key_fp,expires_at,created_at) VALUES (x'11223344','agent','ag_fixture01','node-fixture01','fp-fixture-0001',1700003600000000000,1700000003000000000);
INSERT INTO secrets(id,path,kind,current_version,created_at,metadata_json) VALUES ('sec_fixture01','fixture/example/api-key','api_key',1,1700000004000000000,'{"note":"synthetic"}');
INSERT INTO secrets(id,path,kind,current_version,created_at) VALUES ('sec_fixture02','fixture/example/password','password',1,1700000005000000000);
INSERT INTO secret_versions(secret_id,version,key_id,dek_wrapped,nonce,ciphertext,aad_hash,created_by,created_at)
  VALUES ('sec_fixture01',1,'key-fixture',x'dead',x'beef',x'cafe',x'f00d','op_fixture01',1700000004000000000);
INSERT INTO secret_versions(secret_id,version,key_id,dek_wrapped,nonce,ciphertext,aad_hash,created_by,created_at)
  VALUES ('sec_fixture02',1,'key-fixture',x'dead',x'beef',x'cafe',x'f00d','op_fixture01',1700000005000000000);
INSERT INTO services(id,name,spec_json,secret_id,created_at) VALUES ('svc_fixture01','fixture-service','{"base_url":"https://api.example.invalid"}','sec_fixture01',1700000006000000000);
INSERT INTO policy_docs(version,yaml,sha256,applied_by,applied_at) VALUES (1,cast('profiles: {}' AS BLOB),'0000000000000000000000000000000000000000000000000000000000000000','op_fixture01',1700000007000000000);
INSERT INTO approvals(id,agent_id,node_id,kind,request_json,status,created_at,expires_at) VALUES ('apr_fixture01','ag_fixture01','node-fixture01','secret','{"path":"fixture/example/api-key"}','pending',1700000008000000000,1700000908000000000);
INSERT INTO leases(id,agent_id,name,kind,target,status,issued_at,expires_at) VALUES ('lse_fixture01','ag_fixture01','fixture-lease','static','fixture/example/api-key','active',1700000009000000000,1700003609000000000);
INSERT INTO audit_events(seq,ts,actor_type,actor_id,action,target,decision,hash) VALUES (1,1700000010000000000,'operator','op_fixture01','secret.create','fixture/example/api-key','allow',x'0a0b0c');
INSERT INTO audit_checkpoints(seq,root_hash,signature,created_at) VALUES (1,x'0a0b0c',x'0d0e0f',1700000011000000000);
INSERT INTO system(key,value) VALUES ('mk_wrapped_keyd',x'00112233');
