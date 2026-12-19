ALTER TABLE "action_events" ADD COLUMN "event_type" text;--> statement-breakpoint
ALTER TABLE "action_events" ADD COLUMN "tool_call_id" text;--> statement-breakpoint
ALTER TABLE "action_events" ADD COLUMN "sub_agent_id" text;--> statement-breakpoint
ALTER TABLE "action_events" ADD COLUMN "source_type" text;--> statement-breakpoint
ALTER TABLE "action_events" ADD COLUMN "source_path" text;--> statement-breakpoint
ALTER TABLE "action_events" ADD COLUMN "source_record_index" integer;--> statement-breakpoint
ALTER TABLE "action_events" ADD COLUMN "source_record_sha256" text;--> statement-breakpoint
ALTER TABLE "action_events" ADD COLUMN "confidence" text;--> statement-breakpoint
ALTER TABLE "action_events" ADD COLUMN "command_dialect" text;--> statement-breakpoint
ALTER TABLE "action_events" ADD COLUMN "decision" text;--> statement-breakpoint
ALTER TABLE "action_events" ADD COLUMN "exit_code" integer;--> statement-breakpoint
ALTER TABLE "action_events" ADD COLUMN "duration_ms" bigint;--> statement-breakpoint
ALTER TABLE "action_events" ADD COLUMN "diff_sha256" text;--> statement-breakpoint
ALTER TABLE "action_events" ADD COLUMN "diff_bytes" bigint;--> statement-breakpoint
ALTER TABLE "sessions" ADD COLUMN "parent_session_id" text;--> statement-breakpoint
ALTER TABLE "sessions" ADD COLUMN "session_tree_id" text;--> statement-breakpoint
ALTER TABLE "sessions" ADD COLUMN "sub_agent_id" text;--> statement-breakpoint
CREATE INDEX "action_events_tool_call_idx" ON "action_events" USING btree ("tool_call_id");--> statement-breakpoint
CREATE INDEX "action_events_event_type_idx" ON "action_events" USING btree ("event_type");--> statement-breakpoint
CREATE INDEX "sessions_parent_idx" ON "sessions" USING btree ("parent_session_id");--> statement-breakpoint
CREATE INDEX "sessions_tree_idx" ON "sessions" USING btree ("session_tree_id");