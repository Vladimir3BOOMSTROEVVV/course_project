#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <string.h>
#include <locale.h>
#include <math.h>
#include "telemetry.h"

int main(void) {
    char* comp_names[COMP_COUNT] = { "QUE", "TLS", "DNS" };
    TelemetryData data;
    ReadStats stats;
    double q_que[N], q_tls[N], q_dns[N];
    int st_que[N], st_tls[N], st_dns[N];
    int peaks_que[N], peaks_tls[N], peaks_dns[N];
    int peak_cnt_que, peak_cnt_tls, peak_cnt_dns;
    Incident incidents[N];
    int inc_count = 0;
    int total_read;
    int n_que = 0, n_tls = 0, n_dns = 0;
    int actual_n;
    double mean_que, mean_tls, mean_dns;
    double cv_que, cv_tls, cv_dns;
    double trend_que, trend_tls, trend_dns;
    int max_mean_idx, max_cv_idx;
    int i;
    int bad_type;
    float bad_q;

    setlocale(LC_ALL, "RUS");
    setlocale(LC_NUMERIC, "C");

    printf("Программа контроля облачной инфраструктуры (вариант 8).\n");
    printf("Читает телеметрию из файла input.txt, строит временные ряды QUE, TLS, DNS,\n");
    printf("вычисляет темп роста (K = %d, L = %.2f, D = %d), ищет пики, инциденты и статистики.\n\n", K, L, D);

    for (i = 0; i < N; i++) {
        data.que[i] = 0.0;
        data.tls[i] = 0.0;
        data.dns[i] = 0.0;
        data.has_que[i] = 0;
        data.has_tls[i] = 0;
        data.has_dns[i] = 0;
        q_que[i] = 0.0;
        q_tls[i] = 0.0;
        q_dns[i] = 0.0;
        st_que[i] = 0;
        st_tls[i] = 0;
        st_dns[i] = 0;
    }

    total_read = read_telemetry_file("input.txt", &data, &stats);
    if (total_read < 0) {
        printf("Ошибка: не удалось открыть файл input.txt.\n");
        return 1;
    }
    if (total_read == 0) {
        printf("Ошибка: файл input.txt пуст или не содержит корректных записей.\n");
        return 1;
    }

    for (i = 0; i < N; i++) {
        if (data.has_que[i] == 1) {
            n_que++;
        }
        else {
            break;
        }
    }
    for (i = 0; i < N; i++) {
        if (data.has_tls[i] == 1) {
            n_tls++;
        }
        else {
            break;
        }
    }
    for (i = 0; i < N; i++) {
        if (data.has_dns[i] == 1) {
            n_dns++;
        }
        else {
            break;
        }
    }

    actual_n = n_que;
    if (n_tls < actual_n) {
        actual_n = n_tls;
    }
    if (n_dns < actual_n) {
        actual_n = n_dns;
    }
    if (actual_n == 0) {
        printf("Ошибка: нет ни одного полного отсчёта по всем трём компонентам.\n");
        return 1;
    }

    printf("=== 1. Чтение файла input.txt ===\n");
    printf("Принято корректных записей: %d\n", total_read);
    printf("Пропущено неизвестных кодов (XYZ и др.): %d\n", stats.skipped_unknown);
    printf("Пропущено некорректных записей: %d\n", stats.skipped_invalid);
    printf("Пропущено из-за переполнения массива (t > %d): %d\n\n", N, stats.skipped_overflow);

    printf("Временные ряды (t = 1..%d):\n", actual_n);
    printf("  t |   QUE  |   TLS  |   DNS\n");
    printf("----+--------+--------+-------\n");
    for (i = 0; i < actual_n; i++) {
        printf("  %d | %6.1f | %6.1f | %6.1f\n", i + 1, data.que[i], data.tls[i], data.dns[i]);
    }
    printf("\n");

    printf("=== 2. Производные показатели и контроль состояния (K = %d, L = %.2f) ===\n", K, L);
    if (actual_n <= K) {
        printf("Недостаточно отсчётов для шага K = %d (имеется %d).\n\n", K, actual_n);
    }
    else {
        printf("\nQUE:\n");
        for (i = K; i < actual_n; i++) {
            q_que[i] = calc_ratio(data.que[i], data.que[i - K]);
            st_que[i] = check_state(q_que[i], L);
            if (st_que[i] == 1) {
                printf("  t=%d: Q[%d] = %.4f (|Q - 1| = %.4f) -> ТРЕВОГА\n", i + 1, i, q_que[i], fabs(q_que[i] - 1.0));
            }
            else {
                printf("  t=%d: Q[%d] = %.4f (|Q - 1| = %.4f) -> НОРМА\n", i + 1, i, q_que[i], fabs(q_que[i] - 1.0));
            }
        }
        printf("\nTLS:\n");
        for (i = K; i < actual_n; i++) {
            q_tls[i] = calc_ratio(data.tls[i], data.tls[i - K]);
            st_tls[i] = check_state(q_tls[i], L);
            if (st_tls[i] == 1) {
                printf("  t=%d: Q[%d] = %.4f (|Q - 1| = %.4f) -> ТРЕВОГА\n", i + 1, i, q_tls[i], fabs(q_tls[i] - 1.0));
            }
            else {
                printf("  t=%d: Q[%d] = %.4f (|Q - 1| = %.4f) -> НОРМА\n", i + 1, i, q_tls[i], fabs(q_tls[i] - 1.0));
            }
        }
        printf("\nDNS:\n");
        for (i = K; i < actual_n; i++) {
            q_dns[i] = calc_ratio(data.dns[i], data.dns[i - K]);
            st_dns[i] = check_state(q_dns[i], L);
            if (st_dns[i] == 1) {
                printf("  t=%d: Q[%d] = %.4f (|Q - 1| = %.4f) -> ТРЕВОГА\n", i + 1, i, q_dns[i], fabs(q_dns[i] - 1.0));
            }
            else {
                printf("  t=%d: Q[%d] = %.4f (|Q - 1| = %.4f) -> НОРМА\n", i + 1, i, q_dns[i], fabs(q_dns[i] - 1.0));
            }
        }
        printf("\n");
    }

    printf("=== 3. Анализ динамики: инциденты (ровно 1 проблемный компонент) ===\n");
    for (i = K; i < actual_n; i++) {
        if (check_incident(st_que[i], st_tls[i], st_dns[i]) == 1) {
            if (st_que[i] == 1) {
                bad_type = 0;
                bad_q = (float)q_que[i];
            }
            else if (st_tls[i] == 1) {
                bad_type = 1;
                bad_q = (float)q_tls[i];
            }
            else {
                bad_type = 2;
                bad_q = (float)q_dns[i];
            }
            incidents[inc_count] = create_incident(i + 1, bad_type, 1, bad_q);
            printf("  t=%d: ИНЦИДЕНТ (компонент: %s, type=%d, count=%d, Q=%.4f)\n",
                incidents[inc_count].time, comp_names[incidents[inc_count].type],
                incidents[inc_count].type, incidents[inc_count].count, incidents[inc_count].value);
            inc_count++;
        }
        else {
            printf("  t=%d: инцидента нет\n", i + 1);
        }
    }
    printf("Всего зафиксировано инцидентов: %d\n\n", inc_count);

    printf("=== 4. Поиск локальных пиков (X[i] > X[i-1] и X[i] > X[i+1]) ===\n");
    peak_cnt_que = find_peaks(data.que, actual_n, peaks_que);
    peak_cnt_tls = find_peaks(data.tls, actual_n, peaks_tls);
    peak_cnt_dns = find_peaks(data.dns, actual_n, peaks_dns);
    printf("  QUE (пиков: %d):", peak_cnt_que);
    if (peak_cnt_que == 0) {
        printf(" нет\n");
    }
    else {
        for (i = 0; i < peak_cnt_que; i++) {
            printf(" t=%d (X=%.1f)", peaks_que[i] + 1, data.que[peaks_que[i]]);
        }
        printf("\n");
    }
    printf("  TLS (пиков: %d):", peak_cnt_tls);
    if (peak_cnt_tls == 0) {
        printf(" нет\n");
    }
    else {
        for (i = 0; i < peak_cnt_tls; i++) {
            printf(" t=%d (X=%.1f)", peaks_tls[i] + 1, data.tls[peaks_tls[i]]);
        }
        printf("\n");
    }
    printf("  DNS (пиков: %d):", peak_cnt_dns);
    if (peak_cnt_dns == 0) {
        printf(" нет\n");
    }
    else {
        for (i = 0; i < peak_cnt_dns; i++) {
            printf(" t=%d (X=%.1f)", peaks_dns[i] + 1, data.dns[peaks_dns[i]]);
        }
        printf("\n");
    }
    printf("\n");

    printf("=== 5. Статистический анализ временных рядов X ===\n");
    mean_que = calc_mean(data.que, actual_n);
    mean_tls = calc_mean(data.tls, actual_n);
    mean_dns = calc_mean(data.dns, actual_n);
    cv_que = calc_coefficient_of_variation(data.que, actual_n);
    cv_tls = calc_coefficient_of_variation(data.tls, actual_n);
    cv_dns = calc_coefficient_of_variation(data.dns, actual_n);
    printf("QUE: среднее = %.4f, min = %.2f, max = %.2f, размах = %.2f, std = %.4f, CV = %.4f (%.2f%%)\n", mean_que, calc_min(data.que, actual_n), calc_max(data.que, actual_n), calc_range(data.que, actual_n), calc_std_dev(data.que, actual_n), cv_que, cv_que * 100.0);
    printf("TLS: среднее = %.4f, min = %.2f, max = %.2f, размах = %.2f, std = %.4f, CV = %.4f (%.2f%%)\n", mean_tls, calc_min(data.tls, actual_n), calc_max(data.tls, actual_n), calc_range(data.tls, actual_n), calc_std_dev(data.tls, actual_n), cv_tls, cv_tls * 100.0);
    printf("DNS: среднее = %.4f, min = %.2f, max = %.2f, размах = %.2f, std = %.4f, CV = %.4f (%.2f%%)\n\n", mean_dns, calc_min(data.dns, actual_n), calc_max(data.dns, actual_n), calc_range(data.dns, actual_n), calc_std_dev(data.dns, actual_n), cv_dns, cv_dns * 100.0);

    printf("=== 6. Сравнение частей интервала (2-я часть минус 1-я часть) ===\n");
    trend_que = compare_interval_parts(data.que, actual_n);
    trend_tls = compare_interval_parts(data.tls, actual_n);
    trend_dns = compare_interval_parts(data.dns, actual_n);
    if (trend_que > EPS) {
        printf("  QUE: разность средних = %+.4f (рост)\n", trend_que);
    }
    else if (trend_que < -EPS) {
        printf("  QUE: разность средних = %+.4f (снижение)\n", trend_que);
    }
    else {
        printf("  QUE: разность средних = %+.4f (стабильно)\n", trend_que);
    }

    if (trend_tls > EPS) {
        printf("  TLS: разность средних = %+.4f (рост)\n", trend_tls);
    }
    else if (trend_tls < -EPS) {
        printf("  TLS: разность средних = %+.4f (снижение)\n", trend_tls);
    }
    else {
        printf("  TLS: разность средних = %+.4f (стабильно)\n", trend_tls);
    }

    if (trend_dns > EPS) {
        printf("  DNS: разность средних = %+.4f (рост)\n\n", trend_dns);
    }
    else if (trend_dns < -EPS) {
        printf("  DNS: разность средних = %+.4f (снижение)\n\n", trend_dns);
    }
    else {
        printf("  DNS: разность средних = %+.4f (стабильно)\n\n", trend_dns);
    }
    printf("=== 7. Сравнение компонентов ===\n");
    max_mean_idx = compare_components(mean_que, mean_tls, mean_dns);
    max_cv_idx = compare_components(cv_que, cv_tls, cv_dns);
    printf("  Наибольшее среднее значение X: %s\n", comp_names[max_mean_idx]);
    printf("  Наибольшая изменчивость (CV): %s\n", comp_names[max_cv_idx]);
    return 0;
}
