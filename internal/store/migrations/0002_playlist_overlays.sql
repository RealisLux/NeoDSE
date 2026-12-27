-- Scheduled overlays are part of the published playlist.
ALTER TABLE desired_states ADD COLUMN overlays TEXT NOT NULL DEFAULT '{}'
    CHECK(json_type(overlays) = 'object');

-- Retire the former display overrides. Do not assign schedules to unpublished content.
UPDATE display_settings
SET overrides = json_remove(overrides, '$.fullscreen_clock', '$.fullscreen_clock_interval',
    '$.fullscreen_clock_offset', '$.fullscreen_clock_duration',
    '$.fullscreen_clock_seconds', '$.fullscreen_clock_date'),
    version = lower(hex(randomblob(16)))
WHERE EXISTS (SELECT 1 FROM json_each(overrides) WHERE key GLOB 'fullscreen_clock*');
