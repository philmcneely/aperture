CREATE TABLE "assistant_usage" (
	"id" text PRIMARY KEY NOT NULL,
	"machine_id" text NOT NULL,
	"bundle_id" text NOT NULL,
	"uses" integer DEFAULT 0 NOT NULL,
	"first_day" text NOT NULL,
	"last_day" text NOT NULL,
	"source" text NOT NULL,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "assistant_usage_uq" ON "assistant_usage" USING btree ("machine_id","bundle_id");--> statement-breakpoint
CREATE INDEX "assistant_usage_machine_idx" ON "assistant_usage" USING btree ("machine_id");