USE redflag;

-- PATTERN 1: VELOCITY FRAUD
-- Find users making 30 or more transactions in one day.

SELECT
    user_id,
    DATE(txn_time) AS attack_date,
    COUNT(*) AS daily_txn_count
FROM transactions
GROUP BY
    user_id,
    DATE(txn_time)
HAVING COUNT(*) >= 30
ORDER BY daily_txn_count DESC;

-- Findings: 50 suspicious user-days identified.
-- Example: User 14556 made 60 transactions on 2024-05-28.
-- Example: User 14564 made 59 transactions on 2024-02-15.


-- PATTERN 2: ROUND-AMOUNT CLUSTERING
-- Find users with 15 or more transactions
-- using exact round amounts.

SELECT
    user_id,
    COUNT(*) AS round_txn_count,
    SUM(amount) AS total_round_amount
FROM transactions
WHERE amount IN (100, 200, 500, 1000, 2000, 5000, 10000)
GROUP BY user_id
HAVING COUNT(*) >= 15
ORDER BY round_txn_count DESC;

-- Findings: 25 suspicious users identified.
-- Example: User 14533 made 29 round-amount transactions, with a total round amount of 77300.
-- Example: User 14548 made 28 round-amount transactions, with a total round amount of 85200.

-- PATTERN 3: CARD TESTING
-- Find users making 30 or more transactions
-- below Rs. 10 in a single day.

SELECT
    user_id,
    DATE(txn_time) AS attack_date,
    COUNT(*) AS small_txn_count
FROM transactions
WHERE amount < 10
GROUP BY
    user_id,
    DATE(txn_time)
HAVING COUNT(*) >= 30
ORDER BY small_txn_count DESC;

-- Findings: 20 suspicious user-days found.
-- Example: User 14560 made 32 small transactions on 2024-06-11.
-- Example: User 14571 made 55 small transactions on 2024-02-19.

-- PATTERN 4: FAILED-THEN-SUCCEEDED
-- Find users with 20 or more failed transactions.

SELECT
    user_id,
    COUNT(*) AS failed_txn_count,
    MAX(txn_time) AS last_failed_time
FROM transactions
WHERE status = 'FAILED'
GROUP BY user_id
HAVING COUNT(*) >= 20
   AND EXISTS (
       SELECT 1
       FROM transactions AS successful
       WHERE successful.user_id = transactions.user_id
         AND successful.status = 'SUCCESS'
         AND successful.txn_time > (
             SELECT MAX(failed.txn_time)
             FROM transactions AS failed
             WHERE failed.user_id = transactions.user_id
               AND failed.status = 'FAILED'
         )
   )
ORDER BY failed_txn_count DESC;


-- Findings: 25 suspicious users found.
-- Example: User 14595 had 35 failed transactions.
-- Example: User 14593 had 34 failed transactions.

-- PATTERN 5: ODD-HOUR CONCENTRATION
-- Find users with 80% or more of transactions
-- occurring between 2 AM and 5 AM,
-- with at least 30 total transactions.

SELECT
    user_id,
    COUNT(*) AS total_txns,
    SUM(
        CASE
            WHEN HOUR(txn_time) BETWEEN 2 AND 4
            THEN 1
            ELSE 0
        END
    ) AS odd_hour_txns,
    ROUND(
        SUM(
            CASE
                WHEN HOUR(txn_time) BETWEEN 2 AND 4
                THEN 1
                ELSE 0
            END
        ) * 100.0 / COUNT(*),
        2
    ) AS odd_hour_percentage
FROM transactions
GROUP BY user_id
HAVING COUNT(*) >= 30
   AND odd_hour_percentage >= 80
ORDER BY odd_hour_percentage DESC;

-- Findings: 20 suspicious users found.
-- Example: User 14606 made 52 transactions, out of which 49 occurred during odd hours (94.23%).
-- Example: User 14619 made 33 transactions, out of which 30 occurred during odd hours (90.91%).

-- PATTERN 6: MULE ACCOUNTS
-- Find users with 8 or more CREDIT transactions.

SELECT
    user_id,
    COUNT(*) AS credit_txn_count,
    SUM(amount) AS total_credit_amount
FROM transactions
WHERE txn_type = 'CREDIT'
GROUP BY user_id
HAVING COUNT(*) >= 8
ORDER BY credit_txn_count DESC;

-- Findings: 30 suspicious users found.
-- Example: User 14630 made 15 credit transactions with a total credit amount of 879367.37.
-- Example: User 14637 made 15 credit transactions with a total credit amount of 874166.19.

-- PATTERN 7: REFUND ABUSE
-- Find users with 20+ total transactions
-- and a refund ratio greater than 40%.

SELECT
    user_id,
    COUNT(*) AS total_txns,
    SUM(
        CASE
            WHEN txn_type = 'REFUND'
            THEN 1
            ELSE 0
        END
    ) AS refund_count,
    ROUND(
        SUM(
            CASE
                WHEN txn_type = 'REFUND'
                THEN 1
                ELSE 0
            END
        ) * 100.0 / COUNT(*),
        2
    ) AS refund_percentage
FROM transactions
GROUP BY user_id
HAVING COUNT(*) >= 20
   AND SUM(
       CASE
           WHEN txn_type = 'REFUND'
           THEN 1
           ELSE 0
       END
   ) * 1.0 / COUNT(*) > 0.40
ORDER BY refund_percentage DESC;

-- Findings: 24 suspicious users found.
-- Example: User 14670 made 50 transactions, out of which 32 were refunds (64.00%).
-- Example: User 14657 made 60 transactions, out of which 36 were refunds (60.00%).

-- PATTERN 8: MERCHANT COLLUSION
-- Find merchants where the top 5 users
-- generate more than 60% of transaction value.

WITH merchant_user_volume AS (
    SELECT
        merchant_id,
        user_id,
        SUM(amount) AS user_total
    FROM transactions
    GROUP BY merchant_id, user_id
),

ranked_users AS (
    SELECT
        merchant_id,
        user_id,
        user_total,
        ROW_NUMBER() OVER (
            PARTITION BY merchant_id
            ORDER BY user_total DESC
        ) AS user_rank,
        SUM(user_total) OVER (
            PARTITION BY merchant_id
        ) AS merchant_total
    FROM merchant_user_volume
),

merchant_concentration AS (
    SELECT
        merchant_id,
        MAX(merchant_total) AS merchant_total,
        SUM(
            CASE
                WHEN user_rank <= 5
                THEN user_total
                ELSE 0
            END
        ) AS top_5_total
    FROM ranked_users
    GROUP BY merchant_id
)

SELECT
    merchant_id,
    merchant_total,
    top_5_total,
    ROUND(
        top_5_total * 100.0 / merchant_total,
        2
    ) AS concentration_percentage
FROM merchant_concentration
WHERE top_5_total / merchant_total > 0.60
ORDER BY concentration_percentage DESC;

-- Findings:15 suspicious merchants found.
-- Example: Merchant 12 had a total transaction amount of 2177212.35, of which 2175353.42 came from the top 5 users (99.91% concentration).
-- Example: Merchant 8 had a total transaction amount of 1613683.39, of which 1611603.39 came from the top 5 users (99.87% concentration).

-- PATTERN 9: JUST-UNDER-THRESHOLD (STRUCTURING)
-- Find users making 10 or more transactions
-- of exactly Rs. 9,999.

SELECT
    user_id,
    COUNT(*) AS threshold_txn_count,
    SUM(amount) AS total_amount
FROM transactions
WHERE amount = 9999.00
GROUP BY user_id
HAVING COUNT(*) >= 10
ORDER BY threshold_txn_count DESC;

-- Findings: 20 suspicious users found.
-- Example: User 14693 made 22 transactions crossing the defined threshold, with a total amount of 219978.00.
-- Example: User 14680 made 25 transactions crossing the defined threshold, with a total amount of 249975.00.

-- PATTERN 10: DORMANT-THEN-ACTIVE
-- Find users with a gap of 90+ days
-- followed by 15+ transactions.

WITH transaction_gaps AS (
    SELECT
        user_id,
        txn_time,
        LAG(txn_time) OVER (
            PARTITION BY user_id
            ORDER BY txn_time
        ) AS previous_txn_time
    FROM transactions
),

dormant_events AS (
    SELECT
        user_id,
        MIN(txn_time) AS reactivation_time
    FROM transaction_gaps
    WHERE previous_txn_time IS NOT NULL
      AND TIMESTAMPDIFF(
          DAY,
          previous_txn_time,
          txn_time
      ) >= 90
    GROUP BY user_id
),

post_gap_activity AS (
    SELECT
        d.user_id,
        d.reactivation_time,
        COUNT(t.user_id) AS post_gap_txns
    FROM dormant_events d
    JOIN transactions t
        ON d.user_id = t.user_id
       AND t.txn_time >= d.reactivation_time
    GROUP BY
        d.user_id,
        d.reactivation_time
)

SELECT
    user_id,
    reactivation_time,
    post_gap_txns
FROM post_gap_activity
WHERE post_gap_txns >= 15
ORDER BY post_gap_txns DESC;

-- Findings: 26 suspicious users found.
-- Example: User 14526 resumed activity on 2024-05-20 at 09:29:14 after a dormant period, making 55 transactions afterward.
-- Example: User 14708 resumed activity on 2024-06-24 at 00:25:00 after a dormant period, making 28 transactions afterward.

-- PATTERN 11: VELOCITY SPIKE
-- Expected suspects: 35-45

WITH monthly_transactions AS (
    SELECT
        user_id,
        DATE_FORMAT(txn_time, '%Y-%m') AS txn_month,
        COUNT(*) AS monthly_txn_count
    FROM transactions
    GROUP BY
        user_id,
        DATE_FORMAT(txn_time, '%Y-%m')
),
user_statistics AS (
    SELECT
        user_id,
        AVG(monthly_txn_count) AS avg_monthly_txns,
        MAX(monthly_txn_count) AS peak_monthly_txns
    FROM monthly_transactions
    GROUP BY user_id
)
SELECT
    user_id,
    ROUND(avg_monthly_txns, 2) AS avg_monthly_txns,
    peak_monthly_txns,
    ROUND(
        peak_monthly_txns / avg_monthly_txns, 2
    ) AS spike_ratio
FROM user_statistics
WHERE peak_monthly_txns >= 20
  AND peak_monthly_txns >= 5 * avg_monthly_txns
ORDER BY spike_ratio DESC;

-- Findings: 3 suspicious users found.
-- Example: User 14517 had an average of 8.00 monthly transactions and a peak of 41 transactions (5.13x average).
-- Example: User 14504 had an average of 8.83 monthly transactions and a peak of 45 transactions (5.09x average).

-- PATTERN 12: GEOGRAPHIC IMPOSSIBILITY
-- Expected: 15 unique suspicious users

WITH location_check AS (
    SELECT
        user_id,
        city,
        txn_time,

        LAG(city) OVER (
            PARTITION BY user_id
            ORDER BY txn_time
        ) AS previous_city,

        LAG(txn_time) OVER (
            PARTITION BY user_id
            ORDER BY txn_time
        ) AS previous_txn_time

    FROM transactions
),

suspicious_pairs AS (
    SELECT
        user_id,
        previous_city,
        city AS current_city,
        previous_txn_time,
        txn_time AS current_txn_time,

        TIMESTAMPDIFF(
            MINUTE,
            previous_txn_time,
            txn_time
        ) AS gap_minutes

    FROM location_check

    WHERE previous_city IS NOT NULL
      AND city <> previous_city
      AND TIMESTAMPDIFF(
          MINUTE,
          previous_txn_time,
          txn_time
      ) BETWEEN 0 AND 60
)

SELECT
    user_id,
    COUNT(*) AS suspicious_pair_count
FROM suspicious_pairs
GROUP BY user_id
ORDER BY suspicious_pair_count DESC;

-- Findings: 15 suspicious users found.
-- Example: User 14751 had 7 suspicious transaction pairs involving transactions in different cities within 60 minutes.
-- Example: User 14750 had 6 suspicious transaction pairs involving transactions in different cities within 60 minutes.
