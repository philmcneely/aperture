CREATE TABLE "audit_anchor_cursors" (
	"sink_id" text PRIMARY KEY NOT NULL,
	"chain_id" text NOT NULL,
	"last_collected_seq" integer DEFAULT 0 NOT NULL,
	"last_collected_head_hash" text,
	"last_anchor_checkpoint_id" text,
	"consecutive_failures" integer DEFAULT 0 NOT NULL,
	"last_error" text,
	"next_attempt_at" timestamp with time zone,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "audit_anchor_deliveries" (
	"id" text PRIMARY KEY NOT NULL,
	"sink_id" text NOT NULL,
	"chain_id" text NOT NULL,
	"kind" text NOT NULL,
	"checkpoint_id" text,
	"first_seq" integer,
	"last_seq" integer,
	"head_hash" text NOT NULL,
	"row_count" integer NOT NULL,
	"external_ref" text,
	"receipt" jsonb NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE INDEX "audit_anchor_deliveries_sink_chain_idx" ON "audit_anchor_deliveries" USING btree ("sink_id","chain_id","kind");
--> statement-breakpoint
CREATE UNIQUE INDEX "audit_anchor_deliveries_unique_idx" ON "audit_anchor_deliveries" USING btree ("sink_id","chain_id","kind","checkpoint_id","first_seq","last_seq","head_hash");
