"""Every timeout and limit, in one place (BUILD_GUIDE section 5).

Later milestones import these names. Changing a timeout means editing
this file, so a demo and a test cannot drift apart.
"""

# DESIGN CHOICE: the login read timeout is unspecified. BUILD_GUIDE suggests 5 s.
HANDSHAKE_TIMEOUT_S = 5.0

# Section 8: a PENDING request dies after 15 s and both users return to READY.
PENDING_TIMEOUT_S = 15.0

# Section 9: an unused S1 expires 30 s after CHAT_OK.
S1_EXPIRY_S = 30.0

# Section 8: at most one outstanding CHAT_REQ, and at most five per minute.
MAX_OUTSTANDING_REQUESTS = 1
CHAT_REQ_LIMIT = 5
CHAT_REQ_WINDOW_S = 60.0

# Section 14: the new listener accepts a valid proof within 2 s, and closes
# after 5 s if nobody completes resume.
FIRST_FRAME_TIMEOUT_S = 2.0
UNUSED_LISTENER_TIMEOUT_S = 5.0

# Section 12: abort resume after 5 s; give the cut fallback 30 s total.
RESUME_ABORT_S = 5.0
FALLBACK_TOTAL_S = 30.0

# DESIGN CHOICE: scheduled moves are every 120 s. Jitter is unspecified;
# BUILD_GUIDE G8 suggests plus or minus 20 s, run by the exposed-endpoint owner.
SCHEDULED_PERIOD_S = 120.0
SCHEDULED_JITTER_S = 20.0

# Section 13: cooldown starts at 15 s and doubles. At most 6 moves in 5 minutes.
COOLDOWN_BASE_S = 15.0
MAX_MOVES = 6
MOVE_BUDGET_WINDOW_S = 300.0

# DESIGN CHOICE: G7. Reset the cooldown to 15 s after 5 minutes with no move.
# Skip the last 3 endpoints when picking a successor.
COOLDOWN_RESET_S = 300.0
SKIP_RECENT_ENDPOINTS = 3

# Section 13 warm-up: the first 30 one-second windows use absolute caps.
WARMUP_S = 30.0
WARMUP_CONN_CAP = 20
WARMUP_INVALID_CAP = 10
WARMUP_TIMEOUT_CAP = 10
STRAY_QUEUE_CAP = 20
STRAY_WORKER_COUNT = 5
# DESIGN CHOICE: the report's processing-delay signal has no numeric mapping.
# Map a queued task's wait linearly to full pressure over this interval.
PROCESSING_DELAY_CAP_S = 2.0

# Section 13 scoring. R >= 0.6 in 2 of the last 3 windows triggers a move.
# Pressure can add at most 0.25. The baseline updates only when R < 0.3.
RISK_TRIGGER = 0.6
RISK_WINDOW_COUNT = 3
RISK_HITS_REQUIRED = 2
PRESSURE_WEIGHT = 0.25
BASELINE_MAX_R = 0.3
Z_ZERO_BELOW = 3.0
Z_ONE_ABOVE = 6.0

# DESIGN CHOICE: G6. Quiet chat has deviation 0, so z is undefined without a
# floor. EWMA weight and the hard-cap rule are unspecified in the report.
SD_FLOOR = 1.0
EWMA_ALPHA = 0.1

# DESIGN CHOICE: G5. Pad protected plaintext up to a multiple of 256 bytes.
# Short chat text is capped near 200 bytes so every chat frame is the same size.
PAD_MULTIPLE = 256
MAX_CHAT_TEXT = 200

# Section 2 transport cap, and the server's bounded worker pool (M2 suggestion).
MAX_FRAME = 64 * 1024
MAX_WORKERS = 32

# DESIGN CHOICE: the report caps handshake floods but does not give a number.
# This bounds how many logins run at once. It is a resource limit, not an
# identity check, and it does not look at the source address (Section 3, G13).
MAX_UNAUTHENTICATED = 32

# Server listen port used in the Wireshark notes (BUILD_GUIDE section 4).
SERVER_PORT = 5000
