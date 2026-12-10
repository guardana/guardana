-- The panel lists the sources a tenant holds submissions from by stepping through
-- this index one name at a time, so the listing costs one probe per source however
-- long the history is. `(project_id, source)` from 0003 serves an unpinned key; a
-- pinned key also constrains the environment, which that index cannot skip over.
create index submissions_project_environment_source_idx
    on submissions (project_id, environment, source);
