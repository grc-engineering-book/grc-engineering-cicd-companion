-- Sample identity data for the Chapter 3 SQL example.
CREATE TABLE users (
  username     TEXT PRIMARY KEY,
  role         TEXT NOT NULL,
  last_login   TEXT,          -- ISO 8601 date, NULL if never
  disabled     INTEGER NOT NULL DEFAULT 0
);
INSERT INTO users VALUES
  ('akim',      'admin',   '2026-06-01', 0),
  ('bfrost',    'admin',   '2026-01-15', 0),
  ('cdiaz',     'analyst', '2026-05-30', 0),
  ('svc-etl',   'admin',   NULL,         0),
  ('dlopez',    'admin',   '2025-12-02', 1);

-- Enabled admin accounts with no login in the 90 days before 2026-06-09.
SELECT username, role, COALESCE(last_login, 'never') AS last_login
FROM users
WHERE role = 'admin'
  AND disabled = 0
  AND (last_login IS NULL
       OR last_login < date('2026-06-09', '-90 days'))
ORDER BY username;
