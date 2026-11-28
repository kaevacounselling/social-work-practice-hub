CREATE TABLE users (
 id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 username varchar(32) NOT NULL,
 salt char(32) NOT NULL,
 password_hash char(64) NOT NULL,
 CONSTRAINT username_format CHECK (username ~ '^[A-Za-z0-9_-]{3,32}$')
);
CREATE UNIQUE INDEX users_username_ci ON users (lower(username));
CREATE TABLE sessions (
 token_hash char(64) PRIMARY KEY,
 user_id integer NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 expires timestamptz NOT NULL
);
CREATE INDEX sessions_user ON sessions(user_id);
CREATE INDEX sessions_expiry ON sessions(expires);
CREATE TABLE results (
 id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 user_id integer NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 correct integer NOT NULL,
 total integer NOT NULL CHECK (total BETWEEN 1 AND 122),
 level integer NOT NULL CHECK (level BETWEEN -1 AND 2),
 mode text NOT NULL CHECK (mode IN ('practice','exam')),
 track integer NOT NULL CHECK (track BETWEEN 0 AND 3),
 CHECK (correct BETWEEN 0 AND total)
);
CREATE INDEX results_user ON results(user_id,id);
CREATE TABLE rate_limits (
 key char(64) PRIMARY KEY,
 expires timestamptz NOT NULL,
 attempts integer NOT NULL CHECK (attempts >= 1)
);
CREATE INDEX rate_expiry ON rate_limits(expires);
