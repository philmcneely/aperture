CREATE TABLE "rule_dryrun_reviews" (
	"rule_id" text NOT NULL,
	"event_id" text NOT NULL,
	"rule_version" text NOT NULL,
	"session_id" text NOT NULL,
	"machine_id" text NOT NULL,
	"label" text NOT NULL,
	"note" text DEFAULT '' NOT NULL,
	"reviewed_by" text NOT NULL,
	"reviewed_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "rule_dryrun_reviews_rule_id_event_id_pk" PRIMARY KEY("rule_id","event_id")
);
--> statement-breakpoint
CREATE INDEX "rule_reviews_label_idx" ON "rule_dryrun_reviews" USING btree ("label");--> statement-breakpoint
CREATE INDEX "rule_reviews_rule_idx" ON "rule_dryrun_reviews" USING btree ("rule_id");--> statement-breakpoint
CREATE INDEX "rule_reviews_reviewed_idx" ON "rule_dryrun_reviews" USING btree ("reviewed_at");
