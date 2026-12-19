== 001_initial.sql
CREATE TABLE public."folders" (
  "tenant_id" text NOT NULL DEFAULT current_setting('app.tenant'),
  "id" uuid NOT NULL,
  "code" text NOT NULL,
  "region" text NOT NULL,
  "created_time" timestamp with time zone NOT NULL DEFAULT now(),
  "updated_time" timestamp with time zone NOT NULL DEFAULT now(),
  "version" bigint NOT NULL DEFAULT 1,
  CONSTRAINT "folders_pkey" PRIMARY KEY ("tenant_id", "id")
);
CREATE UNIQUE INDEX "folders_code_key" ON public."folders" ("tenant_id", "code");
CREATE UNIQUE INDEX "folders_region_code_key" ON public."folders" ("tenant_id", "region", "code");
CREATE TABLE public."projects" (
  "tenant_id" text NOT NULL DEFAULT current_setting('app.tenant'),
  "id" uuid NOT NULL,
  "name" text NOT NULL,
  "created_time" timestamp with time zone NOT NULL DEFAULT now(),
  "updated_time" timestamp with time zone NOT NULL DEFAULT now(),
  "version" bigint NOT NULL DEFAULT 1,
  CONSTRAINT "projects_pkey" PRIMARY KEY ("tenant_id", "id")
);
CREATE TABLE public."settings" (
  "tenant_id" text NOT NULL DEFAULT current_setting('app.tenant'),
  "id" uuid NOT NULL,
  "folder_id" uuid NOT NULL,
  "name" text NOT NULL,
  "value" text NOT NULL,
  "state" text NOT NULL,
  "created_time" timestamp with time zone NOT NULL DEFAULT now(),
  "updated_time" timestamp with time zone NOT NULL DEFAULT now(),
  "version" bigint NOT NULL DEFAULT 1,
  CONSTRAINT "settings_pkey" PRIMARY KEY ("tenant_id", "id"),
  CONSTRAINT "settings_folder_id_fkey" FOREIGN KEY ("tenant_id", "folder_id") REFERENCES public."folders" ("tenant_id", "id")
);
CREATE UNIQUE INDEX "settings_folder_id_name_key" ON public."settings" ("tenant_id", "folder_id", "name");
CREATE UNIQUE INDEX "one_open_value" ON public."settings" ("tenant_id", "value") WHERE "state" = 'open';
CREATE TABLE public."sprints" (
  "tenant_id" text NOT NULL DEFAULT current_setting('app.tenant'),
  "id" uuid NOT NULL,
  "project_id" uuid NOT NULL,
  "name" text NOT NULL,
  "created_time" timestamp with time zone NOT NULL DEFAULT now(),
  "updated_time" timestamp with time zone NOT NULL DEFAULT now(),
  "version" bigint NOT NULL DEFAULT 1,
  CONSTRAINT "sprints_pkey" PRIMARY KEY ("tenant_id", "id"),
  CONSTRAINT "sprints_project_id_fkey" FOREIGN KEY ("tenant_id", "project_id") REFERENCES public."projects" ("tenant_id", "id")
);
CREATE UNIQUE INDEX "sprints_project_id_id_key" ON public."sprints" ("tenant_id", "project_id", "id");
CREATE TABLE public."tickets" (
  "tenant_id" text NOT NULL DEFAULT current_setting('app.tenant'),
  "id" uuid NOT NULL,
  "project_id" uuid,
  "sprint_id" uuid,
  "title" text NOT NULL,
  "created_time" timestamp with time zone NOT NULL DEFAULT now(),
  "updated_time" timestamp with time zone NOT NULL DEFAULT now(),
  "version" bigint NOT NULL DEFAULT 1,
  CONSTRAINT "tickets_pkey" PRIMARY KEY ("tenant_id", "id"),
  CONSTRAINT "tickets_sprint_id_wcheck" CHECK ("sprint_id" IS NULL OR "project_id" IS NOT NULL),
  CONSTRAINT "tickets_project_id_fkey" FOREIGN KEY ("tenant_id", "project_id") REFERENCES public."projects" ("tenant_id", "id"),
  CONSTRAINT "tickets_sprint_id_fkey" FOREIGN KEY ("tenant_id", "sprint_id") REFERENCES public."sprints" ("tenant_id", "id"),
  CONSTRAINT "tickets_sprint_id_within_fkey" FOREIGN KEY ("tenant_id", "project_id", "sprint_id") REFERENCES public."sprints" ("tenant_id", "project_id", "id")
);
