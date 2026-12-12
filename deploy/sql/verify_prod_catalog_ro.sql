-- Kiểm chứng cách ly quyền tối thiểu và cách ly cụm của role dlatch_catalog_ro trên Production (toni)
-- (10-setup-and-ops-guide §6, HL-51 §5, ADR-019).
-- Phải chạy bằng kết nối trực tiếp của user dlatch_catalog_ro (tuyệt đối không chuyển vai cục bộ):
--   PGPASSWORD="$(cat ~/homelab/secrets/dlatch/catalog-ro-prod.pass)" \
--   psql -h 127.0.0.1 -U dlatch_catalog_ro -d <prod_db> -v ON_ERROR_STOP=1 -f deploy/sql/verify_prod_catalog_ro.sql

\set ON_ERROR_STOP on

DO $$
DECLARE
  r pg_catalog.pg_roles%ROWTYPE;
  membership_count integer;
  leaked_stats_count bigint;
  size_bytes bigint;
  bridge_ext_count bigint;
  fdw_count bigint;
  server_count bigint;
  sub_count bigint;
  stat_sub_count bigint;
  ns record;
  tbl record;
  seq record;
  probed_tables integer := 0;
  probed_seqs integer := 0;
  denied boolean;
BEGIN
  -- 1. Khẳng định đúng danh tính kết nối và các cờ tối thiểu quyền Production trong pg_roles.
  IF current_user <> 'dlatch_catalog_ro' THEN
    RAISE EXCEPTION 'Phải kết nối trực tiếp bằng dlatch_catalog_ro, hiện tại là %', current_user;
  END IF;

  SELECT * INTO r FROM pg_catalog.pg_roles WHERE rolname = 'dlatch_catalog_ro';
  IF NOT FOUND
     OR NOT r.rolcanlogin
     OR r.rolsuper
     OR r.rolcreatedb
     OR r.rolcreaterole
     OR r.rolreplication
     OR r.rolbypassrls
     OR r.rolinherit
     OR r.rolconnlimit < 1
     OR r.rolconnlimit > 2 THEN
    RAISE EXCEPTION 'Thuộc tính pg_roles của dlatch_catalog_ro trên Production không đạt chuẩn tối thiểu quyền';
  END IF;

  SELECT count(*) INTO membership_count
  FROM pg_catalog.pg_auth_members
  WHERE member = r.oid;
  IF membership_count <> 0 THEN
    RAISE EXCEPTION 'dlatch_catalog_ro không được thuộc bất kỳ nhóm role nào (hiện có %)', membership_count;
  END IF;

  -- 2. Khẳng định đủ 4 GUC an toàn cấp phiên (bắt buộc statement_timeout = 10s).
  IF current_setting('default_transaction_read_only') <> 'on' THEN
    RAISE EXCEPTION 'default_transaction_read_only phải là on';
  END IF;
  IF current_setting('statement_timeout') <> '10s' THEN
    RAISE EXCEPTION 'statement_timeout phải là 10s, nhận %', current_setting('statement_timeout');
  END IF;
  IF current_setting('lock_timeout') <> '2s' THEN
    RAISE EXCEPTION 'lock_timeout phải là 2s, nhận %', current_setting('lock_timeout');
  END IF;
  IF current_setting('idle_in_transaction_session_timeout') <> '15s' THEN
    RAISE EXCEPTION 'idle_in_transaction_session_timeout phải là 15s, nhận %',
      current_setting('idle_in_transaction_session_timeout');
  END IF;

  -- 3. Khẳng định đọc được toàn bộ 11 bảng danh mục pg_catalog (05-tech-spec §3.1) và pg_total_relation_size(oid).
  PERFORM count(*) FROM pg_catalog.pg_class;
  PERFORM count(*) FROM pg_catalog.pg_namespace;
  PERFORM count(*) FROM pg_catalog.pg_inherits;
  PERFORM count(*) FROM pg_catalog.pg_stat_user_tables;
  PERFORM count(*) FROM pg_catalog.pg_stat_all_tables;
  PERFORM count(*) FROM pg_catalog.pg_index;
  PERFORM count(*) FROM pg_catalog.pg_constraint;
  PERFORM count(*) FROM pg_catalog.pg_policies;
  PERFORM count(*) FROM pg_catalog.pg_policy;
  PERFORM count(*) FROM pg_catalog.pg_attribute;
  PERFORM count(*) FROM pg_catalog.pg_attrdef;

  SELECT pg_catalog.pg_total_relation_size(c.oid) INTO size_bytes
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname NOT LIKE 'pg_%'
    AND n.nspname <> 'information_schema'
    AND c.relkind = 'r'
  LIMIT 1;

  -- 4. Bắt buộc từ chối SELECT trực tiếp trên pg_catalog.pg_statistic.
  denied := false;
  BEGIN
    PERFORM 1 FROM pg_catalog.pg_statistic LIMIT 1;
  EXCEPTION WHEN insufficient_privilege THEN
    denied := true;
  END;
  IF NOT denied THEN
    RAISE EXCEPTION 'LỖI BẢO MẬT: dlatch_catalog_ro đọc được pg_catalog.pg_statistic';
  END IF;

  -- 5. Bắt buộc pg_stats không rò bất kỳ dòng nào của user schema (chống rò MCV/histogram PII).
  SELECT count(*) INTO leaked_stats_count
  FROM pg_catalog.pg_stats
  WHERE schemaname NOT IN ('pg_catalog', 'information_schema');
  IF leaked_stats_count <> 0 THEN
    RAISE EXCEPTION 'LỖI BẢO MẬT: pg_catalog.pg_stats rò rỉ % dòng của user schema', leaked_stats_count;
  END IF;

  -- 6. Khóa chặt ACL chống vượt rào BEGIN READ WRITE: không có quyền CREATE trên mọi user schema.
  FOR ns IN
    SELECT oid, nspname
    FROM pg_catalog.pg_namespace
    WHERE nspname NOT LIKE 'pg_%'
      AND nspname <> 'information_schema'
  LOOP
    IF pg_catalog.has_schema_privilege('dlatch_catalog_ro', ns.oid, 'CREATE') THEN
      RAISE EXCEPTION 'LỖI BẢO MẬT: dlatch_catalog_ro có quyền CREATE trên schema %', ns.nspname;
    END IF;
  END LOOP;

  -- 7. Duyệt toàn bộ bảng/view user schema: 0 quyền ACL bảng/cột và mọi SELECT đều ném insufficient_privilege.
  FOR tbl IN
    SELECT c.oid, n.nspname, c.relname
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname NOT LIKE 'pg_%'
      AND n.nspname <> 'information_schema'
      AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
    ORDER BY n.nspname, c.relname
  LOOP
    probed_tables := probed_tables + 1;
    IF pg_catalog.has_table_privilege('dlatch_catalog_ro', tbl.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER') THEN
      RAISE EXCEPTION 'LỖI BẢO MẬT: dlatch_catalog_ro còn quyền ACL trên bảng %.%', tbl.nspname, tbl.relname;
    END IF;
    IF pg_catalog.has_any_column_privilege('dlatch_catalog_ro', tbl.oid, 'SELECT, INSERT, UPDATE, REFERENCES') THEN
      RAISE EXCEPTION 'LỖI BẢO MẬT: dlatch_catalog_ro còn quyền ACL cấp cột trên bảng %.%', tbl.nspname, tbl.relname;
    END IF;
    denied := false;
    BEGIN
      EXECUTE format('SELECT 1 FROM %I.%I LIMIT 1', tbl.nspname, tbl.relname);
    EXCEPTION WHEN insufficient_privilege THEN
      denied := true;
    END;
    IF NOT denied THEN
      RAISE EXCEPTION 'LỖI BẢO MẬT: dlatch_catalog_ro đọc được dữ liệu bảng %.%', tbl.nspname, tbl.relname;
    END IF;
  END LOOP;

  -- 8. Duyệt toàn bộ sequence user schema: 0 quyền SELECT/USAGE/UPDATE.
  FOR seq IN
    SELECT c.oid, n.nspname, c.relname
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname NOT LIKE 'pg_%'
      AND n.nspname <> 'information_schema'
      AND c.relkind = 'S'
  LOOP
    probed_seqs := probed_seqs + 1;
    IF pg_catalog.has_sequence_privilege('dlatch_catalog_ro', seq.oid, 'SELECT, USAGE, UPDATE') THEN
      RAISE EXCEPTION 'LỖI BẢO MẬT: dlatch_catalog_ro còn quyền trên sequence %.%', seq.nspname, seq.relname;
    END IF;
  END LOOP;

  -- 9. Bắt buộc từ chối mọi thao tác ghi/DDL do default_transaction_read_only = on.
  denied := false;
  BEGIN
    CREATE TEMP TABLE _dlatch_write_probe(id int);
  EXCEPTION WHEN read_only_sql_transaction THEN
    denied := true;
  END;
  IF NOT denied THEN
    RAISE EXCEPTION 'LỖI BẢO MẬT: dlatch_catalog_ro thực thi được DDL ghi trong phiên read-only';
  END IF;

  -- 10. Kiểm tra cách ly cụm Production toni <-> toni-sit (0 dblink/postgres_fdw/FDW/subscription theo HL-51 §5).
  SELECT count(*) INTO bridge_ext_count
  FROM pg_catalog.pg_extension
  WHERE extname IN ('dblink', 'postgres_fdw');
  IF bridge_ext_count <> 0 THEN
    RAISE EXCEPTION 'LỖI CÁCH LY CỤM: phát hiện % extension nối chéo (dblink/postgres_fdw)', bridge_ext_count;
  END IF;

  SELECT count(*) INTO fdw_count FROM pg_catalog.pg_foreign_data_wrapper;
  IF fdw_count <> 0 THEN
    RAISE EXCEPTION 'LỖI CÁCH LY CỤM: phát hiện % foreign data wrapper trên Production', fdw_count;
  END IF;

  SELECT count(*) INTO server_count FROM pg_catalog.pg_foreign_server;
  IF server_count <> 0 THEN
    RAISE EXCEPTION 'LỖI CÁCH LY CỤM: phát hiện % foreign server trên Production', server_count;
  END IF;

  SELECT count(*) INTO sub_count FROM pg_catalog.pg_subscription;
  IF sub_count <> 0 THEN
    RAISE EXCEPTION 'LỖI CÁCH LY CỤM: phát hiện % logical replication subscription trên Production', sub_count;
  END IF;

  SELECT count(*) INTO stat_sub_count FROM pg_catalog.pg_stat_subscription;
  IF stat_sub_count <> 0 THEN
    RAISE EXCEPTION 'LỖI CÁCH LY CỤM: phát hiện % phiên subscription đang hoạt động trên Production', stat_sub_count;
  END IF;

  RAISE NOTICE 'OK: Production dlatch_catalog_ro đạt cách ly quyền và cách ly cụm tuyệt đối (% bảng/view, % sequence)',
    probed_tables, probed_seqs;
END
$$;
