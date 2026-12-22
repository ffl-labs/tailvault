-- Applied right after migration 0003 (session credential ids).
INSERT INTO sessions(id_hash,kind,principal_id,expires_at,created_at,cred_id,step_up_cred_id) VALUES (x'55667788','operator','op_fixture01',1700003600000000000,1700000013000000000,x'0102030405',x'0102030405');
