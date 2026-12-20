CREATE TABLE "rule_catalog_bundles" (
	"id" text PRIMARY KEY NOT NULL,
	"format" text DEFAULT 'aperture-rule-bundle-v1' NOT NULL,
	"generation" integer NOT NULL,
	"created_at" timestamp with time zone NOT NULL,
	"uploaded_at" timestamp with time zone DEFAULT now() NOT NULL,
	"uploaded_by" text NOT NULL,
	"status" text DEFAULT 'staged' NOT NULL,
	"rules" jsonb NOT NULL,
	"rule_count" integer NOT NULL,
	"enabled_count" integer NOT NULL,
	"enforce_count" integer NOT NULL,
	"digest" text NOT NULL,
	"signature" text NOT NULL,
	"note" text DEFAULT '' NOT NULL,
	"rollback_of" text,
	"activated_at" timestamp with time zone,
	"activated_by" text
);
--> statement-breakpoint
CREATE UNIQUE INDEX "rule_catalog_generation_uq" ON "rule_catalog_bundles" USING btree ("generation");--> statement-breakpoint
CREATE INDEX "rule_catalog_status_idx" ON "rule_catalog_bundles" USING btree ("status");--> statement-breakpoint
CREATE INDEX "rule_catalog_created_idx" ON "rule_catalog_bundles" USING btree ("created_at");
