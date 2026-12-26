// SPDX-License-Identifier: BSD-3-Clause
#pragma once
namespace npw {
constexpr int kAppId = 0x6e707764;   // "npwd"
constexpr int kSchemaVersion = 1;

constexpr const char *kSchema = R"SQL(
CREATE TABLE node(
  id       INTEGER PRIMARY KEY,
  uuid     BLOB NOT NULL UNIQUE,
  parent   INTEGER REFERENCES node(id) ON DELETE CASCADE,
  ord      INTEGER NOT NULL,
  name     TEXT NOT NULL,
  kind     TEXT NOT NULL DEFAULT '',
  content  BLOB,
  sz       INTEGER NOT NULL DEFAULT 0,
  descr    TEXT NOT NULL DEFAULT '',
  icon     TEXT NOT NULL DEFAULT '',
  expires  TEXT NOT NULL DEFAULT '',
  created  INTEGER NOT NULL,
  modified INTEGER NOT NULL,
  written  INTEGER NOT NULL    -- when the content became what it is now
);
CREATE INDEX node_parent ON node(parent, ord);
CREATE TABLE tag(
  node INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  PRIMARY KEY(node, name)
) WITHOUT ROWID;
CREATE INDEX tag_name ON tag(name);
CREATE TABLE history(
  id       INTEGER PRIMARY KEY,
  node     INTEGER NOT NULL REFERENCES node(id) ON DELETE CASCADE,
  kind     TEXT NOT NULL,
  content  BLOB,
  sz       INTEGER NOT NULL,
  written  INTEGER NOT NULL,
  replaced INTEGER NOT NULL
);
CREATE INDEX history_node ON history(node);
CREATE TABLE icon(id INTEGER PRIMARY KEY, png BLOB NOT NULL UNIQUE);

-- One row per file. content is zlib data when it is shorter than sz, else raw:
--   SELECT writefile(path, sqlar_uncompress(content, sz)) FROM files;
-- A slash in a name becomes a full-width slash. Twins, and names that would
-- collide with content or description.txt, get their id appended.
CREATE VIEW files(path, sz, content) AS
WITH RECURSIVE
 safe(id, parent, n) AS (
  SELECT id, parent, CASE WHEN name IN ('.', '..') THEN name || '_'
                     ELSE replace(replace(name, '/', '／'), char(0), '') END FROM node),
 uniq(id, parent, n) AS (
  SELECT id, parent, CASE WHEN EXISTS(SELECT 1 FROM safe t WHERE t.parent IS s.parent
         AND t.n = s.n AND t.id < s.id)
         OR n IN ('content', 'description.txt') THEN n || ' #' || id ELSE n END FROM safe s),
 tree(id, path) AS (
  SELECT id, n FROM uniq WHERE parent IS NULL
  UNION ALL SELECT u.id, t.path || '/' || u.n FROM uniq u JOIN tree t ON u.parent = t.id)
SELECT path || CASE WHEN EXISTS(SELECT 1 FROM node k WHERE k.parent = node.id)
                      OR EXISTS(SELECT 1 FROM node d WHERE d.id = node.id AND d.descr <> '')
               THEN '/content' ELSE '' END, sz, content
  FROM node JOIN tree USING(id) WHERE kind <> ''
UNION ALL
SELECT path || '/description.txt', length(CAST(descr AS BLOB)), CAST(descr AS BLOB)
  FROM node JOIN tree USING(id) WHERE descr <> '';
)SQL";
} // namespace npw
