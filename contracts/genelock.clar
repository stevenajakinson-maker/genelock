;; GeneLock - Blockchain Genetic Data Protection
;; A smart contract for managing access control to genetic data

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u102))
(define-constant err-already-exists (err u103))
(define-constant err-invalid-params (err u104))
(define-constant err-access-expired (err u105))
(define-constant err-insufficient-payment (err u106))
(define-constant err-already-deleted (err u107))
(define-constant err-access-denied (err u108))

;; Data Variables
(define-data-var next-data-id uint u1)
(define-data-var next-access-id uint u1)
(define-data-var next-log-id uint u1)
(define-data-var contract-active bool true)

;; Data Maps

;; Stores genetic data information (not actual data, just encrypted references)
(define-map genetic-data
  { data-id: uint }
  {
    owner: principal,
    data-hash: (string-ascii 256),
    description: (string-utf8 256),
    registered-at: uint,
    updated-at: uint,
    deleted: bool,
    deletion-requested-at: (optional uint),
    access-price: uint,
    emergency-access-enabled: bool,
    consent-status: bool
  }
)

;; Tracks who owns which data IDs
(define-map user-data-registry
  { owner: principal, data-id: uint }
  { active: bool }
)

;; Access control list - who has access to what data
(define-map access-control
  { data-id: uint, accessor: principal }
  {
    granted-by: principal,
    granted-at: uint,
    expires-at: uint,
    revoked: bool,
    revoked-at: (optional uint),
    access-type: (string-ascii 64),
    payment-amount: (optional uint)
  }
)

;; Access requests - pending or processed
(define-map access-requests
  { request-id: uint }
  {
    data-id: uint,
    requester: principal,
    requested-at: uint,
    status: (string-ascii 32),
    payment-offered: (optional uint),
    reason: (string-utf8 512),
    processed-at: (optional uint)
  }
)

;; Access logs - immutable record of all data access
(define-map access-logs
  { log-id: uint }
  {
    data-id: uint,
    accessor: principal,
    accessed-at: uint,
    action: (string-ascii 64),
    success: bool
  }
)

;; Track access log IDs by data ID for efficient querying
(define-map data-access-log-index
  { data-id: uint, log-id: uint }
  { indexed: bool }
)

;; Emergency access registry
(define-map emergency-contacts
  { data-owner: principal, contact: principal }
  {
    authorized: bool,
    authorized-at: uint,
    contact-type: (string-ascii 64)
  }
)

;; Public Functions

;; Log data access (internal helper exposed as public for transparency)
(define-public (log-data-access (data-id uint) (accessor principal) (action (string-ascii 64)) (success bool))
  (let
    (
      (log-id (var-get next-log-id))
      (current-block stacks-block-height)
    )
    (begin
      (map-set access-logs
        { log-id: log-id }
        {
          data-id: data-id,
          accessor: accessor,
          accessed-at: current-block,
          action: action,
          success: success
        }
      )
      
      ;; Index the log for this data ID
      (map-set data-access-log-index
        { data-id: data-id, log-id: log-id }
        { indexed: true }
      )
      
      (var-set next-log-id (+ log-id u1))
      (ok log-id)
    )
  )
)

;; Register new genetic data
(define-public (register-genetic-data (data-hash (string-ascii 256)) (description (string-utf8 256)) (access-price uint))
  (let
    (
      (data-id (var-get next-data-id))
      (caller tx-sender)
    )
    (asserts! (var-get contract-active) err-unauthorized)
    (asserts! (> (len data-hash) u0) err-invalid-params)
    (asserts! (> (len description) u0) err-invalid-params)
    
    ;; Store genetic data info
    (map-set genetic-data
      { data-id: data-id }
      {
        owner: caller,
        data-hash: data-hash,
        description: description,
        registered-at: stacks-block-height,
        updated-at: stacks-block-height,
        deleted: false,
        deletion-requested-at: none,
        access-price: access-price,
        emergency-access-enabled: false,
        consent-status: true
      }
    )
    
    ;; Register ownership
    (map-set user-data-registry
      { owner: caller, data-id: data-id }
      { active: true }
    )
    
    ;; Increment data ID counter
    (var-set next-data-id (+ data-id u1))
    
    ;; Log the registration
    (unwrap-panic (log-data-access data-id caller "register" true))
    
    (ok data-id)
  )
)

;; Update data hash (for re-encryption or updates)
(define-public (update-data-hash (data-id uint) (new-hash (string-ascii 256)))
  (let
    (
      (data (unwrap! (map-get? genetic-data { data-id: data-id }) err-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq caller (get owner data)) err-unauthorized)
    (asserts! (not (get deleted data)) err-already-deleted)
    (asserts! (> (len new-hash) u0) err-invalid-params)
    
    (map-set genetic-data
      { data-id: data-id }
      (merge data {
        data-hash: new-hash,
        updated-at: stacks-block-height
      })
    )
    
    (unwrap-panic (log-data-access data-id caller "update-hash" true))
    (ok true)
  )
)

;; Grant access to another principal
(define-public (grant-access (data-id uint) (accessor principal) (duration uint) (payment (optional uint)))
  (let
    (
      (data (unwrap! (map-get? genetic-data { data-id: data-id }) err-not-found))
      (caller tx-sender)
      (expires-at (+ stacks-block-height duration))
    )
    (asserts! (is-eq caller (get owner data)) err-unauthorized)
    (asserts! (not (get deleted data)) err-already-deleted)
    (asserts! (get consent-status data) err-access-denied)
    (asserts! (> duration u0) err-invalid-params)
    
    ;; Create or update access control entry
    (map-set access-control
      { data-id: data-id, accessor: accessor }
      {
        granted-by: caller,
        granted-at: stacks-block-height,
        expires-at: expires-at,
        revoked: false,
        revoked-at: none,
        access-type: "granted",
        payment-amount: payment
      }
    )
    
    (unwrap-panic (log-data-access data-id accessor "grant-access" true))
    (ok true)
  )
)

;; Revoke access from a principal
(define-public (revoke-access (data-id uint) (accessor principal))
  (let
    (
      (data (unwrap! (map-get? genetic-data { data-id: data-id }) err-not-found))
      (access (unwrap! (map-get? access-control { data-id: data-id, accessor: accessor }) err-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq caller (get owner data)) err-unauthorized)
    
    (map-set access-control
      { data-id: data-id, accessor: accessor }
      (merge access {
        revoked: true,
        revoked-at: (some stacks-block-height)
      })
    )
    
    (unwrap-panic (log-data-access data-id accessor "revoke-access" true))
    (ok true)
  )
)

;; Request access to genetic data
(define-public (request-access (data-id uint) (reason (string-utf8 512)) (payment-offered (optional uint)))
  (let
    (
      (data (unwrap! (map-get? genetic-data { data-id: data-id }) err-not-found))
      (request-id (var-get next-access-id))
      (caller tx-sender)
    )
    (asserts! (not (get deleted data)) err-already-deleted)
    (asserts! (> (len reason) u0) err-invalid-params)
    
    ;; Verify payment if required
    (if (> (get access-price data) u0)
      (asserts! (is-some payment-offered) err-insufficient-payment)
      true
    )
    
    (map-set access-requests
      { request-id: request-id }
      {
        data-id: data-id,
        requester: caller,
        requested-at: stacks-block-height,
        status: "pending",
        payment-offered: payment-offered,
        reason: reason,
        processed-at: none
      }
    )
    
    (var-set next-access-id (+ request-id u1))
    (unwrap-panic (log-data-access data-id caller "request-access" true))
    (ok request-id)
  )
)

;; Check if a principal has valid access
(define-public (check-access (data-id uint) (accessor principal))
  (let
    (
      (data (unwrap! (map-get? genetic-data { data-id: data-id }) err-not-found))
      (access (map-get? access-control { data-id: data-id, accessor: accessor }))
    )
    (asserts! (not (get deleted data)) err-already-deleted)
    
    (match access
      access-record
        (if (and
              (not (get revoked access-record))
              (< stacks-block-height (get expires-at access-record))
              (get consent-status data))
          (begin
            (unwrap-panic (log-data-access data-id accessor "check-access" true))
            (ok true)
          )
          (begin
            (unwrap-panic (log-data-access data-id accessor "check-access" false))
            err-access-expired
          )
        )
      (begin
        (unwrap-panic (log-data-access data-id accessor "check-access" false))
        err-access-denied
      )
    )
  )
)

;; Extend access duration for existing access
(define-public (extend-access (data-id uint) (accessor principal) (additional-duration uint))
  (let
    (
      (data (unwrap! (map-get? genetic-data { data-id: data-id }) err-not-found))
      (access (unwrap! (map-get? access-control { data-id: data-id, accessor: accessor }) err-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq caller (get owner data)) err-unauthorized)
    (asserts! (not (get revoked access)) err-access-denied)
    (asserts! (> additional-duration u0) err-invalid-params)
    
    (map-set access-control
      { data-id: data-id, accessor: accessor }
      (merge access {
        expires-at: (+ (get expires-at access) additional-duration)
      })
    )
    
    (unwrap-panic (log-data-access data-id accessor "extend-access" true))
    (ok true)
  )
)

;; Request data deletion
(define-public (request-data-deletion (data-id uint))
  (let
    (
      (data (unwrap! (map-get? genetic-data { data-id: data-id }) err-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq caller (get owner data)) err-unauthorized)
    (asserts! (not (get deleted data)) err-already-deleted)
    
    (map-set genetic-data
      { data-id: data-id }
      (merge data {
        deleted: true,
        deletion-requested-at: (some stacks-block-height)
      })
    )
    
    (unwrap-panic (log-data-access data-id caller "request-deletion" true))
    (ok true)
  )
)

;; Set emergency access
(define-public (set-emergency-access (data-id uint) (enabled bool))
  (let
    (
      (data (unwrap! (map-get? genetic-data { data-id: data-id }) err-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq caller (get owner data)) err-unauthorized)
    
    (map-set genetic-data
      { data-id: data-id }
      (merge data {
        emergency-access-enabled: enabled,
        updated-at: stacks-block-height
      })
    )
    
    (unwrap-panic (log-data-access data-id caller "set-emergency-access" true))
    (ok true)
  )
)

;; Update consent status
(define-public (update-consent-status (data-id uint) (status bool))
  (let
    (
      (data (unwrap! (map-get? genetic-data { data-id: data-id }) err-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq caller (get owner data)) err-unauthorized)
    
    (map-set genetic-data
      { data-id: data-id }
      (merge data {
        consent-status: status,
        updated-at: stacks-block-height
      })
    )
    
    (unwrap-panic (log-data-access data-id caller "update-consent" true))
    (ok true)
  )
)

;; Authorize emergency contact
(define-public (authorize-emergency-contact (contact principal) (contact-type (string-ascii 64)))
  (let
    (
      (caller tx-sender)
    )
    (map-set emergency-contacts
      { data-owner: caller, contact: contact }
      {
        authorized: true,
        authorized-at: stacks-block-height,
        contact-type: contact-type
      }
    )
    (ok true)
  )
)

;; Revoke emergency contact
(define-public (revoke-emergency-contact (contact principal))
  (let
    (
      (caller tx-sender)
      (emergency (unwrap! (map-get? emergency-contacts { data-owner: caller, contact: contact }) err-not-found))
    )
    (map-set emergency-contacts
      { data-owner: caller, contact: contact }
      (merge emergency { authorized: false })
    )
    (ok true)
  )
)

;; Update access price
(define-public (update-access-price (data-id uint) (new-price uint))
  (let
    (
      (data (unwrap! (map-get? genetic-data { data-id: data-id }) err-not-found))
      (caller tx-sender)
    )
    (asserts! (is-eq caller (get owner data)) err-unauthorized)
    
    (map-set genetic-data
      { data-id: data-id }
      (merge data {
        access-price: new-price,
        updated-at: stacks-block-height
      })
    )
    (ok true)
  )
)

;; Read-only Functions

;; Get genetic data information
(define-read-only (get-data-info (data-id uint))
  (ok (map-get? genetic-data { data-id: data-id }))
)

;; Get access control information
(define-read-only (get-access-info (data-id uint) (accessor principal))
  (ok (map-get? access-control { data-id: data-id, accessor: accessor }))
)

;; Get access request
(define-read-only (get-access-request (request-id uint))
  (ok (map-get? access-requests { request-id: request-id }))
)

;; Get access log entry
(define-read-only (get-access-log (log-id uint))
  (ok (map-get? access-logs { log-id: log-id }))
)

;; Check if user owns data
(define-read-only (is-data-owner (owner principal) (data-id uint))
  (match (map-get? genetic-data { data-id: data-id })
    data (ok (is-eq owner (get owner data)))
    (ok false)
  )
)

;; Get emergency contact authorization
(define-read-only (get-emergency-contact (data-owner principal) (contact principal))
  (ok (map-get? emergency-contacts { data-owner: data-owner, contact: contact }))
)

;; Get current data ID counter
(define-read-only (get-next-data-id)
  (ok (var-get next-data-id))
)

;; Get current access request ID counter
(define-read-only (get-next-access-id)
  (ok (var-get next-access-id))
)

;; Get current log ID counter
(define-read-only (get-next-log-id)
  (ok (var-get next-log-id))
)

;; Check if contract is active
(define-read-only (is-contract-active)
  (ok (var-get contract-active))
)

;; Admin function to pause contract (only owner)
(define-public (set-contract-active (active bool))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (var-set contract-active active)
    (ok true)
  )
)

;; private functions
;;

