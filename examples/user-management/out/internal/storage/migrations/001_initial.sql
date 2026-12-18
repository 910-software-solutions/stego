CREATE TABLE public."activity_entries" (
  "tenant_id" text NOT NULL DEFAULT current_setting('app.tenant'),
  "id" uuid NOT NULL,
  "source_type" character varying(50) NOT NULL,
  "source_id" character varying(255) NOT NULL,
  "action" character varying(100) NOT NULL,
  "detail" jsonb,
  "created_time" timestamp with time zone NOT NULL DEFAULT now(),
  "updated_time" timestamp with time zone NOT NULL DEFAULT now(),
  "version" bigint NOT NULL DEFAULT 1,
  "authz_token" text NOT NULL DEFAULT '',
  CONSTRAINT "activity_entries_pkey" PRIMARY KEY ("tenant_id", "id")
);
CREATE INDEX "activity_entries_source_type_search" ON public."activity_entries" ("tenant_id" COLLATE pg_catalog."C", "source_type" COLLATE pg_catalog."C");
CREATE INDEX "activity_entries_source_id_search" ON public."activity_entries" ("tenant_id" COLLATE pg_catalog."C", "source_id" COLLATE pg_catalog."C");
CREATE INDEX "activity_entries_action_search" ON public."activity_entries" ("tenant_id" COLLATE pg_catalog."C", "action" COLLATE pg_catalog."C");
CREATE TABLE public."organizations" (
  "tenant_id" text NOT NULL DEFAULT current_setting('app.tenant'),
  "id" uuid NOT NULL,
  "name" character varying(255) NOT NULL,
  "description" character varying(1000),
  "created_time" timestamp with time zone NOT NULL DEFAULT now(),
  "updated_time" timestamp with time zone NOT NULL DEFAULT now(),
  "version" bigint NOT NULL DEFAULT 1,
  "authz_token" text NOT NULL DEFAULT '',
  CONSTRAINT "organizations_pkey" PRIMARY KEY ("tenant_id", "id"),
  CONSTRAINT "organizations_name_check" CHECK (char_length("name") >= 1)
);
CREATE INDEX "organizations_name_search" ON public."organizations" ("tenant_id" COLLATE pg_catalog."C", "name" COLLATE pg_catalog."C");
CREATE INDEX "organizations_description_search" ON public."organizations" ("tenant_id" COLLATE pg_catalog."C", "description" COLLATE pg_catalog."C");
CREATE UNIQUE INDEX "organizations_name_key" ON public."organizations" ("tenant_id" COLLATE pg_catalog."C", "name" COLLATE pg_catalog."C");
CREATE TABLE public."org_settings" (
  "tenant_id" text NOT NULL DEFAULT current_setting('app.tenant'),
  "id" uuid NOT NULL,
  "org_id" uuid NOT NULL,
  "key" character varying(255) NOT NULL,
  "value" jsonb NOT NULL,
  "generation" bigint NOT NULL,
  "created_time" timestamp with time zone NOT NULL DEFAULT now(),
  "updated_time" timestamp with time zone NOT NULL DEFAULT now(),
  "version" bigint NOT NULL DEFAULT 1,
  "authz_token" text NOT NULL DEFAULT '',
  CONSTRAINT "org_settings_pkey" PRIMARY KEY ("tenant_id", "id"),
  CONSTRAINT "org_settings_org_id_fkey" FOREIGN KEY ("tenant_id", "org_id") REFERENCES public."organizations" ("tenant_id", "id")
);
CREATE INDEX "org_settings_org_id_search" ON public."org_settings" ("tenant_id" COLLATE pg_catalog."C", "org_id");
CREATE INDEX "org_settings_key_search" ON public."org_settings" ("tenant_id" COLLATE pg_catalog."C", "key" COLLATE pg_catalog."C");
CREATE INDEX "org_settings_generation_search" ON public."org_settings" ("tenant_id" COLLATE pg_catalog."C", "generation");
CREATE UNIQUE INDEX "org_settings_org_id_key_key" ON public."org_settings" ("tenant_id" COLLATE pg_catalog."C", "org_id", "key" COLLATE pg_catalog."C");
CREATE TABLE public."users" (
  "tenant_id" text NOT NULL DEFAULT current_setting('app.tenant'),
  "id" uuid NOT NULL,
  "email" character varying(255) NOT NULL,
  "display_name" character varying(100) NOT NULL,
  "role" text NOT NULL,
  "org_id" uuid NOT NULL,
  "metadata" jsonb,
  "created_time" timestamp with time zone NOT NULL DEFAULT now(),
  "updated_time" timestamp with time zone NOT NULL DEFAULT now(),
  "version" bigint NOT NULL DEFAULT 1,
  "authz_token" text NOT NULL DEFAULT '',
  CONSTRAINT "users_pkey" PRIMARY KEY ("tenant_id", "id"),
  CONSTRAINT "users_display_name_check" CHECK (char_length("display_name") >= 1),
  CONSTRAINT "users_role_check" CHECK ("role" IN ('admin', 'member', 'viewer')),
  CONSTRAINT "users_org_id_fkey" FOREIGN KEY ("tenant_id", "org_id") REFERENCES public."organizations" ("tenant_id", "id")
);
CREATE INDEX "users_email_search" ON public."users" ("tenant_id" COLLATE pg_catalog."C", "email" COLLATE pg_catalog."C");
CREATE INDEX "users_display_name_search" ON public."users" ("tenant_id" COLLATE pg_catalog."C", "display_name" COLLATE pg_catalog."C");
CREATE INDEX "users_role_search" ON public."users" ("tenant_id" COLLATE pg_catalog."C", "role" COLLATE pg_catalog."C");
CREATE INDEX "users_org_id_search" ON public."users" ("tenant_id" COLLATE pg_catalog."C", "org_id");
CREATE UNIQUE INDEX "users_email_key" ON public."users" ("tenant_id" COLLATE pg_catalog."C", "email" COLLATE pg_catalog."C");
