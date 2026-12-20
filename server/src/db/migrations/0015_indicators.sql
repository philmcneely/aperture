CREATE TABLE "indicators" (
	"id" text PRIMARY KEY NOT NULL,
	"type" text NOT NULL,
	"value" text NOT NULL,
	"machine_id" text NOT NULL,
	"owner_email" text NOT NULL,
	"count" integer DEFAULT 1 NOT NULL,
	"first_seen_at" timestamp with time zone NOT NULL,
	"last_seen_at" timestamp with time zone NOT NULL,
	"sample_pivots" jsonb NOT NULL
);
--> statement-breakpoint
CREATE INDEX "indicators_type_idx" ON "indicators" USING btree ("type");--> statement-breakpoint
CREATE INDEX "indicators_value_idx" ON "indicators" USING btree ("value");--> statement-breakpoint
CREATE INDEX "indicators_machine_idx" ON "indicators" USING btree ("machine_id");--> statement-breakpoint
CREATE INDEX "indicators_owner_idx" ON "indicators" USING btree ("owner_email");--> statement-breakpoint
CREATE INDEX "indicators_last_seen_idx" ON "indicators" USING btree ("last_seen_at");
