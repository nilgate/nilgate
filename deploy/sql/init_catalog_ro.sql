-- Khởi tạo role chỉ-đọc tối thiểu quyền dlatch_catalog_ro trên PostgreSQL 16 (10-setup-and-ops-guide §6, HL-20).
-- Quy trình chuẩn với thư mục bí mật 0700 / tệp mật khẩu 0600 (tuyệt đối không lưu mật khẩu trong kho mã):
--   mkdir -p -m 0700 ~/homelab/secrets/dlatch
--   chmod 0600 ~/homelab/secrets/dlatch/catalog-ro.pass
--   psql -v ON_ERROR_STOP=1 \
--        -v dlatch_catalog_ro_password="$(cat ~/homelab/secrets/dlatch/catalog-ro.pass)" \
--        -f deploy/sql/init_catalog_ro.sql

\set ON_ERROR_STOP on

\if :{?dlatch_catalog_ro_password}
\else
  DO $$ BEGIN RAISE EXCEPTION 'ERR: thieu bien -v dlatch_catalog_ro_password=... (doc tu tep bi mat 0600)'; END $$;
\endif

-- Kiểm tra độ dài mật khẩu qua \gset + \if (lệnh kiểm không gây lỗi SQL nên không rò plaintext vào PG log;
-- nhánh lỗi chỉ ném thông báo tĩnh không chứa mật khẩu để psql thoát mã khác 0 dưới ON_ERROR_STOP=1).
SELECT length(btrim(:'dlatch_catalog_ro_password')) >= 12 AS password_length_ok \gset
\if :password_length_ok
\else
  DO $$ BEGIN RAISE EXCEPTION 'ERR: mat khau dlatch_catalog_ro phai co it nhat 12 ky tu'; END $$;
\endif

-- Tạo role idempotent khi chưa tồn tại (biến psql không mở rộng trong khối DO $$).
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'dlatch_catalog_ro') THEN
    CREATE ROLE dlatch_catalog_ro NOLOGIN;
  END IF;
END
$$;

-- Khóa chặt thuộc tính tối thiểu quyền và mật khẩu truyền ngoài từ tệp bí mật 0600.
ALTER ROLE dlatch_catalog_ro
  WITH LOGIN
  PASSWORD :'dlatch_catalog_ro_password'
  NOSUPERUSER
  NOCREATEDB
  NOCREATEROLE
  NOREPLICATION
  NOBYPASSRLS
  NOINHERIT
  CONNECTION LIMIT 2;

-- Thu hồi toàn bộ tư cách thành viên role cũ (pg_auth_members) để đảm bảo không còn quyền kế thừa/SET ROLE.
DO $$
DECLARE
  grp record;
BEGIN
  FOR grp IN
    SELECT r.rolname
    FROM pg_catalog.pg_auth_members m
    JOIN pg_catalog.pg_roles r ON r.oid = m.roleid
    JOIN pg_catalog.pg_roles u ON u.oid = m.member
    WHERE u.rolname = 'dlatch_catalog_ro'
  LOOP
    EXECUTE format('REVOKE %I FROM dlatch_catalog_ro', grp.rolname);
  END LOOP;
END
$$;

-- Khóa 4 GUC an toàn ở cấp phiên cho mọi kết nối của dlatch_catalog_ro.
ALTER ROLE dlatch_catalog_ro SET default_transaction_read_only = on;
ALTER ROLE dlatch_catalog_ro SET statement_timeout = '10s';
ALTER ROLE dlatch_catalog_ro SET lock_timeout = '2s';
ALTER ROLE dlatch_catalog_ro SET idle_in_transaction_session_timeout = '15s';

-- Cấp quyền CONNECT động trên CSDL hiện tại (không hardcode tên CSDL).
SELECT current_database() AS target_db \gset
REVOKE ALL ON DATABASE :"target_db" FROM dlatch_catalog_ro;
GRANT CONNECT ON DATABASE :"target_db" TO dlatch_catalog_ro;

-- Chỉ cấp USAGE trên các schema người dùng và thu hồi mọi quyền trên bảng/sequence/routine
-- (không chỉnh sửa quyền của PUBLIC để tránh ảnh hưởng ứng dụng hiện hữu).
DO $$
DECLARE
  rec record;
BEGIN
  FOR rec IN
    SELECT nspname
    FROM pg_catalog.pg_namespace
    WHERE nspname NOT LIKE 'pg_%'
      AND nspname <> 'information_schema'
  LOOP
    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM dlatch_catalog_ro', rec.nspname);
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO dlatch_catalog_ro', rec.nspname);
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM dlatch_catalog_ro', rec.nspname);
    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM dlatch_catalog_ro', rec.nspname);
    EXECUTE format('REVOKE ALL ON ALL ROUTINES IN SCHEMA %I FROM dlatch_catalog_ro', rec.nspname);
  END LOOP;
END
$$;

-- Bảo vệ bổ sung bảng thống kê chứa MCV/histogram nội bộ PostgreSQL.
REVOKE ALL ON TABLE pg_catalog.pg_statistic FROM dlatch_catalog_ro;
