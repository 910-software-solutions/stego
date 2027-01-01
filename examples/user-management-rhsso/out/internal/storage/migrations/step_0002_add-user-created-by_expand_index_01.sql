CREATE INDEX CONCURRENTLY IF NOT EXISTS "users_created_by_search" ON public."users" ("tenant_id" COLLATE pg_catalog."C", "created_by" COLLATE pg_catalog."C");
