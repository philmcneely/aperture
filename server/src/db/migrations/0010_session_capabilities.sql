CREATE TABLE "session_capabilities" (
	"id" text PRIMARY KEY NOT NULL,
	"agent_id" text NOT NULL,
	"session_id" text NOT NULL,
	"machine_id" text,
	"classes" jsonb NOT NULL,
	"hosts" jsonb NOT NULL,
	"signature" text NOT NULL,
	"issued_by" text NOT NULL,
	"issued_at" timestamp with time zone NOT NULL,
	"expires_at" timestamp with time zone NOT NULL,
	"revoked" boolean DEFAULT false NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE INDEX "session_caps_agent_idx" ON "session_capabilities" USING btree ("agent_id");--> statement-breakpoint
CREATE INDEX "session_caps_session_idx" ON "session_capabilities" USING btree ("session_id");