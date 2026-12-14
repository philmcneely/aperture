CREATE TABLE "browser_usage" (
	"id" text PRIMARY KEY NOT NULL,
	"machine_id" text NOT NULL,
	"browser" text NOT NULL,
	"domain" text NOT NULL,
	"visits" integer DEFAULT 0 NOT NULL,
	"first_day" text NOT NULL,
	"last_day" text NOT NULL,
	"source" text NOT NULL,
	"first_seen_at" timestamp with time zone DEFAULT now() NOT NULL,
	"last_seen_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "agent_hooks" ADD COLUMN "content_hash" text;--> statement-breakpoint
ALTER TABLE "agent_hooks" ADD COLUMN "prev_content_hash" text;--> statement-breakpoint
ALTER TABLE "agent_skills" ADD COLUMN "content_hash" text;--> statement-breakpoint
ALTER TABLE "agent_skills" ADD COLUMN "prev_content_hash" text;--> statement-breakpoint
ALTER TABLE "mcp_servers" ADD COLUMN "binary_path" text;--> statement-breakpoint
ALTER TABLE "mcp_servers" ADD COLUMN "binary_hash" text;--> statement-breakpoint
ALTER TABLE "mcp_servers" ADD COLUMN "prev_binary_hash" text;--> statement-breakpoint
CREATE UNIQUE INDEX "browser_usage_uq" ON "browser_usage" USING btree ("machine_id","browser","domain");--> statement-breakpoint
CREATE INDEX "browser_usage_machine_idx" ON "browser_usage" USING btree ("machine_id");