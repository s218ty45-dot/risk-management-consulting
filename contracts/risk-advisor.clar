(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_NOT_FOUND (err u101))
(define-constant ERR_INVALID_STATUS (err u102))
(define-constant ERR_ASSESSMENT_EXISTS (err u103))

(define-data-var next-assessment-id uint u1)
(define-data-var next-mitigation-id uint u1)
(define-data-var next-program-id uint u1)

(define-map risk-assessments
    { assessment-id: uint }
    {
        client: principal,
        consultant: principal,
        risk-categories: (string-ascii 300),
        severity-level: uint,
        probability-score: uint,
        impact-rating: uint,
        status: (string-ascii 20),
        created-at: uint,
        completed-at: (optional uint)
    }
)

(define-map mitigation-plans
    { mitigation-id: uint }
    {
        assessment-id: uint,
        risk-controls: (string-ascii 500),
        implementation-cost: uint,
        timeline-blocks: uint,
        priority-level: uint,
        status: (string-ascii 20),
        created-at: uint
    }
)

(define-map risk-programs
    { program-id: uint }
    {
        mitigation-id: uint,
        program-name: (string-ascii 100),
        implementation-status: (string-ascii 20),
        effectiveness-score: uint,
        monitoring-frequency: uint,
        last-review: uint,
        next-review: uint
    }
)

(define-map client-assessments
    { client: principal }
    { assessment-ids: (list 20 uint) }
)

(define-map assessment-mitigations
    { assessment-id: uint }
    { mitigation-ids: (list 10 uint) }
)

(define-public (create-risk-assessment (client principal) (categories (string-ascii 300)) (severity uint) (probability uint) (impact uint))
    (let
        (
            (assessment-id (var-get next-assessment-id))
        )
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (asserts! (and (<= severity u10) (<= probability u10) (<= impact u10)) ERR_INVALID_STATUS)
        (map-set risk-assessments
            { assessment-id: assessment-id }
            {
                client: client,
                consultant: tx-sender,
                risk-categories: categories,
                severity-level: severity,
                probability-score: probability,
                impact-rating: impact,
                status: "active",
                created-at: stacks-block-height,
                completed-at: none
            }
        )
        (map-set client-assessments
            { client: client }
            {
                assessment-ids: (unwrap-panic (as-max-len?
                    (append (default-to (list) (get assessment-ids (map-get? client-assessments { client: client }))) assessment-id)
                    u20))
            }
        )
        (var-set next-assessment-id (+ assessment-id u1))
        (ok assessment-id)
    )
)

(define-public (create-mitigation-plan (assessment-id uint) (controls (string-ascii 500)) (cost uint) (timeline uint) (priority uint))
    (let
        (
            (mitigation-id (var-get next-mitigation-id))
            (assessment (unwrap! (map-get? risk-assessments { assessment-id: assessment-id }) ERR_NOT_FOUND))
        )
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (asserts! (<= priority u5) ERR_INVALID_STATUS)
        (map-set mitigation-plans
            { mitigation-id: mitigation-id }
            {
                assessment-id: assessment-id,
                risk-controls: controls,
                implementation-cost: cost,
                timeline-blocks: timeline,
                priority-level: priority,
                status: "planned",
                created-at: stacks-block-height
            }
        )
        (map-set assessment-mitigations
            { assessment-id: assessment-id }
            {
                mitigation-ids: (unwrap-panic (as-max-len?
                    (append (default-to (list) (get mitigation-ids (map-get? assessment-mitigations { assessment-id: assessment-id }))) mitigation-id)
                    u10))
            }
        )
        (var-set next-mitigation-id (+ mitigation-id u1))
        (ok mitigation-id)
    )
)

(define-public (implement-risk-program (mitigation-id uint) (program-name (string-ascii 100)) (monitoring-freq uint))
    (let
        (
            (program-id (var-get next-program-id))
            (mitigation (unwrap! (map-get? mitigation-plans { mitigation-id: mitigation-id }) ERR_NOT_FOUND))
        )
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (map-set risk-programs
            { program-id: program-id }
            {
                mitigation-id: mitigation-id,
                program-name: program-name,
                implementation-status: "active",
                effectiveness-score: u0,
                monitoring-frequency: monitoring-freq,
                last-review: stacks-block-height,
                next-review: (+ stacks-block-height monitoring-freq)
            }
        )
        (map-set mitigation-plans
            { mitigation-id: mitigation-id }
            (merge mitigation { status: "implemented" })
        )
        (var-set next-program-id (+ program-id u1))
        (ok program-id)
    )
)

(define-public (update-program-effectiveness (program-id uint) (effectiveness uint))
    (let
        (
            (program (unwrap! (map-get? risk-programs { program-id: program-id }) ERR_NOT_FOUND))
        )
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (asserts! (<= effectiveness u10) ERR_INVALID_STATUS)
        (map-set risk-programs
            { program-id: program-id }
            (merge program {
                effectiveness-score: effectiveness,
                last-review: stacks-block-height,
                next-review: (+ stacks-block-height (get monitoring-frequency program))
            })
        )
        (ok true)
    )
)

(define-public (complete-assessment (assessment-id uint))
    (let
        (
            (assessment (unwrap! (map-get? risk-assessments { assessment-id: assessment-id }) ERR_NOT_FOUND))
        )
        (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
        (map-set risk-assessments
            { assessment-id: assessment-id }
            (merge assessment {
                status: "completed",
                completed-at: (some stacks-block-height)
            })
        )
        (ok true)
    )
)

(define-read-only (get-risk-assessment (assessment-id uint))
    (map-get? risk-assessments { assessment-id: assessment-id })
)

(define-read-only (get-mitigation-plan (mitigation-id uint))
    (map-get? mitigation-plans { mitigation-id: mitigation-id })
)

(define-read-only (get-risk-program (program-id uint))
    (map-get? risk-programs { program-id: program-id })
)

(define-read-only (get-client-assessments (client principal))
    (default-to (list) (get assessment-ids (map-get? client-assessments { client: client })))
)

(define-read-only (get-assessment-mitigations (assessment-id uint))
    (default-to (list) (get mitigation-ids (map-get? assessment-mitigations { assessment-id: assessment-id })))
)

(define-read-only (calculate-risk-score (severity uint) (probability uint) (impact uint))
    (* (* severity probability) impact)
)
