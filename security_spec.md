# Security Specification — Lost & Found Management (`lostItems`)

## 1. Data Invariants
1. Every document in `/lostItems/{itemId}` MUST belong to an authenticated, email-verified user (`ownerId == request.auth.uid`).
2. `itemId` MUST match `^[a-zA-Z0-9_\-]+$` and be between 1 and 128 characters.
3. Initial status on `create` MUST strictly be `'보관중'`.
4. Only transition `'보관중' -> '반환 완료'` is allowed on `update`, modifying ONLY `status` and `updatedAt`. Once `'반환 완료'` (terminal state), no further updates are permitted.
5. `createdAt` and `updatedAt` MUST equal `request.time` on `create`; `createdAt` and `ownerId` are immutable on `update`, and `updatedAt` MUST equal `request.time`.
6. No shadow fields or oversized strings (`itemName <= 120`, `category <= 60`, `foundLocation <= 120`) are allowed.
7. List queries MUST explicitly restrict `resource.data.ownerId == request.auth.uid`.
8. Optional `blindFeature` (max 200 chars) is immutable after `create`; `claimantFeature` (1..200 chars) cannot be set on `create` and is required when transitioning `status` to `'반환 완료'`.

## 2. Dirty Dozen Attack Payloads (All Expected: `PERMISSION_DENIED`)
1. **Unauthenticated read/list**: Unauthenticated `getDocs(collection(db, 'lostItems'))`.
2. **Cross-user list**: Authenticated as User B querying `where('ownerId', '==', 'userA')`.
3. **Cross-user get**: User B attempting `getDoc(doc(db, 'lostItems', 'userA_item'))`.
4. **Identity spoofing on create**: User B creating `{ ownerId: 'userA', ... }`.
5. **Initial state shortcutting**: Creating a document with `status: '반환 완료'`.
6. **Shadow / ghost field injection**: Creating with extra field `{ isAdmin: true }`.
7. **Client-forged timestamp on create**: Creating with `createdAt: new Date(0)` instead of `serverTimestamp()`.
8. **Oversized string poisoning**: Creating with `itemName` of 500 characters (> 120).
9. **Path ID poisoning**: Creating at `/lostItems/bad$id` or 200-char ID.
10. **Terminal state reversal**: Updating a `'반환 완료'` item back to `'보관중'`.
11. **Immutable field tampering on update**: Updating `itemName` or `ownerId` along with `status`.
12. **Unverified email write**: Authenticated user with `email_verified: false` attempting `create` or `update`.
