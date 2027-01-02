CREATE INDEX CONCURRENTLY IF NOT EXISTS "users_updated_by_search" ON public."users" ("tenant_id" COLLATE pg_catalog."C", "updated_by" COLLATE pg_catalog."C");
