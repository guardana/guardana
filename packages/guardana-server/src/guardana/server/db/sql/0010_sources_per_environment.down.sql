-- Only an index: no row changes, and a pinned key's source listing works without it,
-- reading more rows to do so.
drop index if exists submissions_project_environment_source_idx;
