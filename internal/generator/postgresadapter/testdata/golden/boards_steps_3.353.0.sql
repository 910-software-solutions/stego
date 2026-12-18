== 001_initial.sql
CREATE TABLE public."boards" (
  "tenant_id" text NOT NULL DEFAULT current_setting('app.tenant'),
  "id" uuid NOT NULL,
  "title" text NOT NULL,
  "created_time" timestamp with time zone NOT NULL DEFAULT now(),
  "updated_time" timestamp with time zone NOT NULL DEFAULT now(),
  "version" bigint NOT NULL DEFAULT 1,
  CONSTRAINT "boards_pkey" PRIMARY KEY ("tenant_id", "id")
);
CREATE INDEX "boards_title_search" ON public."boards" ("tenant_id" COLLATE pg_catalog."C", "title" COLLATE pg_catalog."C");
== step_0001_add-card_expand.sql
CREATE TABLE public."cards" (
  "tenant_id" text NOT NULL DEFAULT current_setting('app.tenant'),
  "id" uuid NOT NULL,
  "board_id" uuid NOT NULL,
  "code" text,
  "created_time" timestamp with time zone NOT NULL DEFAULT now(),
  "updated_time" timestamp with time zone NOT NULL DEFAULT now(),
  "version" bigint NOT NULL DEFAULT 1,
  CONSTRAINT "cards_pkey" PRIMARY KEY ("tenant_id", "id"),
  CONSTRAINT "cards_board_id_fkey" FOREIGN KEY ("tenant_id", "board_id") REFERENCES public."boards" ("tenant_id", "id")
);
CREATE INDEX "cards_code_search" ON public."cards" ("tenant_id" COLLATE pg_catalog."C", "code" COLLATE pg_catalog."C");
CREATE UNIQUE INDEX "cards_code_key" ON public."cards" ("tenant_id", "code");
ALTER TABLE public."cards" ENABLE ROW LEVEL SECURITY;
ALTER TABLE public."cards" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS stego_tenant ON public."cards";
CREATE POLICY stego_tenant ON public."cards" USING ("tenant_id" = pg_catalog.current_setting('app.tenant', true)) WITH CHECK ("tenant_id" = pg_catalog.current_setting('app.tenant', true));
== step_0002_add-board-note_expand.sql
ALTER TABLE public."boards" ADD COLUMN "note" character varying(40);
ALTER TABLE public."boards" ADD CONSTRAINT "boards_note_check" CHECK (char_length("note") >= 1) NOT VALID;
== step_0002_add-board-note_expand_index_01.sql
CREATE INDEX CONCURRENTLY IF NOT EXISTS "boards_note_search" ON public."boards" ("tenant_id" COLLATE pg_catalog."C", "note" COLLATE pg_catalog."C");
== step_0002_add-board-note_expand_validate.sql
ALTER TABLE public."boards" VALIDATE CONSTRAINT "boards_note_check";
== step_0003_add-board-rank_expand.sql
ALTER TABLE public."boards" ADD COLUMN "rank" integer NOT NULL DEFAULT 0;
== step_0003_add-board-rank_expand_index_01.sql
CREATE INDEX CONCURRENTLY IF NOT EXISTS "boards_rank_search" ON public."boards" ("tenant_id" COLLATE pg_catalog."C", "rank");
