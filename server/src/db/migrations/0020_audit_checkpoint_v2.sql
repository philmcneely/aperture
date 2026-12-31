CREATE TABLE "audit_chain_meta" (
	"id" integer PRIMARY KEY NOT NULL,
	"chain_id" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "audit_chain_meta_singleton" CHECK ("id" = 1),
	CONSTRAINT "audit_chain_meta_chain_id_unique" UNIQUE("chain_id")
);
--> statement-breakpoint
INSERT INTO "audit_chain_meta" ("id", "chain_id") VALUES (1, gen_random_uuid()::text);
--> statement-breakpoint
ALTER TABLE "audit_checkpoints" ADD COLUMN "version" integer DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE "audit_checkpoints" ADD COLUMN "chain_id" text;--> statement-breakpoint
ALTER TABLE "audit_checkpoints" ADD COLUMN "checkpoint_seq" integer;--> statement-breakpoint
ALTER TABLE "audit_checkpoints" ADD COLUMN "head_seq" integer;--> statement-breakpoint
ALTER TABLE "audit_checkpoints" ADD COLUMN "previous_checkpoint_id" text;--> statement-breakpoint
ALTER TABLE "audit_checkpoints" ADD COLUMN "previous_head_hash" text;--> statement-breakpoint
ALTER TABLE "audit_checkpoints" ADD COLUMN "previous_row_count" integer;--> statement-breakpoint
ALTER TABLE "audit_checkpoints" ADD COLUMN "key_fingerprint" text;--> statement-breakpoint
CREATE UNIQUE INDEX "audit_checkpoints_chain_seq_uq" ON "audit_checkpoints" USING btree ("chain_id","checkpoint_seq");
