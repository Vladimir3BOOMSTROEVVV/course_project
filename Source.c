#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <string.h>
#include <locale.h>
#include <math.h>
#define N 5
#define K 2
#define L 0.05
#define D 5
#define EPS 1e-9
#define COMP_COUNT 3
#define CODE_LEN 16
#define RECORD_LEN 64

typedef struct {
    int time;
    int type;
    int count;
    float value;
} Incident;

/* Прототипы функций */
int is_known_component(const char* code);
int parse_record(const char* record, double* value, int* time_step, char* code);
int read_telemetry_file(const char* filename,
    double que[N], double tls[N], double dns[N],
    int has_que[N], int has_tls[N], int has_dns[N],
    int* skipped_unknown, int* skipped_invalid, int* skipped_overflow);
double calc_ratio(double current, double previous);
int check_state(double q, double threshold);
int check_incident(int s_que, int s_tls, int s_dns);
Incident create_incident(int time_step, int type, int count, float value);
int find_peaks(const double* arr, int n, int* peaks);
double calc_mean(const double* arr, int n);
double calc_min(const double* arr, int n);
double calc_max(const double* arr, int n);
double calc_range(const double* arr, int n);
double calc_std_dev(const double* arr, int n);
double calc_coefficient_of_variation(const double* arr, int n);
double compare_interval_parts(const double* arr, int n);
int compare_components(double v_que, double v_tls, double v_dns);

int main(void)
{
    const char* comp_names[COMP_COUNT] = { "QUE", "TLS", "DNS" };
    /* Временные ряды исходных значений X и флаги наличия отсчёта */
    double que[N];
    double tls[N];
    double dns[N];
    int has_que[N];
    int has_tls[N];
    int has_dns[N];
    /* Массивы производных показателей Q и состояний (0 - НОРМА, 1 - ТРЕВОГА) */
    double q_que[N];
    double q_tls[N];
    double q_dns[N];
    int st_que[N];
    int st_tls[N];
    int st_dns[N];
    /* Массивы результатов: локальные пики и журнал инцидентов */
    int peaks_que[N];
    int peaks_tls[N];
    int peaks_dns[N];
    int peak_cnt_que;
    int peak_cnt_tls;
    int peak_cnt_dns;
    Incident incidents[N];
    int inc_count;
    /* Счётчики чтения файла */
    int skipped_unknown;
    int skipped_invalid;
    int skipped_overflow;
    int total_read;
    int n_que;
    int n_tls;
    int n_dns;
    int actual_n;

    /* Статистики по компонентам */
    double mean_que, mean_tls, mean_dns;
    double cv_que, cv_tls, cv_dns;
    double trend_que, trend_tls, trend_dns;
    int max_mean_idx;
    int max_cv_idx;

    int i;
    int bad_type;
    float bad_q;

    setlocale(LC_ALL, "RUS");
    setlocale(LC_NUMERIC, "C");

    printf("Программа контроля облачной инфраструктуры (вариант 8).\n");
    printf("Читает телеметрию из файла input.txt, строит временные ряды QUE, TLS, DNS,\n");
    printf("вычисляет темп роста (K = %d, L = %.2f, D = %d), ищет пики, инциденты и статистики.\n\n",
        K, L, D);

    /* Инициализация массивов */
    for (i = 0; i < N; i++)
    {
        que[i] = 0.0;
        tls[i] = 0.0;
        dns[i] = 0.0;
        has_que[i] = 0;
        has_tls[i] = 0;
        has_dns[i] = 0;
        q_que[i] = 0.0;
        q_tls[i] = 0.0;
        q_dns[i] = 0.0;
        st_que[i] = 0;
        st_tls[i] = 0;
        st_dns[i] = 0;
    }

    skipped_unknown = 0;
    skipped_invalid = 0;
    skipped_overflow = 0;

    /* 1. Чтение телеметрии из файла */
    total_read = read_telemetry_file("input.txt",
        que, tls, dns,
        has_que, has_tls, has_dns,
        &skipped_unknown, &skipped_invalid, &skipped_overflow);

    if (total_read < 0)
    {
        printf("Ошибка: не удалось открыть файл input.txt.\n");
        return 1;
    }

    if (total_read == 0)
    {
        printf("Ошибка: файл input.txt пуст или не содержит корректных записей.\n");
        return 1;
    }

    /* Определяем число подряд идущих заполненных отсчётов начиная с t = 1 */
    n_que = 0;
    for (i = 0; i < N; i++)
    {
        if (has_que[i] == 1)
        {
            n_que++;
        }
        else
        {
            break;
        }
    }

    n_tls = 0;
    for (i = 0; i < N; i++)
    {
        if (has_tls[i] == 1)
        {
            n_tls++;
        }
        else
        {
            break;
        }
    }

    n_dns = 0;
    for (i = 0; i < N; i++)
    {
        if (has_dns[i] == 1)
        {
            n_dns++;
        }
        else
        {
            break;
        }
    }

    actual_n = n_que;
    if (n_tls < actual_n)
    {
        actual_n = n_tls;
    }
    if (n_dns < actual_n)
    {
        actual_n = n_dns;
    }

    printf("=== 1. Чтение файла input.txt ===\n");
    printf("Принято корректных записей: %d\n", total_read);
    printf("Пропущено неизвестных кодов (XYZ и др.): %d\n", skipped_unknown);
    printf("Пропущено некорректных записей: %d\n", skipped_invalid);
    printf("Пропущено из-за переполнения массива (t > %d): %d\n\n", N, skipped_overflow);

    if (actual_n == 0)
    {
        printf("Ошибка: нет ни одного полного отсчёта по всем трём компонентам.\n");
        return 1;
    }

    printf("Временные ряды (t = 1..%d):\n", actual_n);
    printf("  t |   QUE  |   TLS  |   DNS\n");
    printf("----+--------+--------+-------\n");
    for (i = 0; i < actual_n; i++)
    {
        printf("  %d | %6.1f | %6.1f | %6.1f\n", i + 1, que[i], tls[i], dns[i]);
    }
    printf("\n");

    /* 2. Расчёт производных показателей Q[i] = X[i] / X[i - K] */
    printf("=== 2. Производные показатели и контроль состояния (K = %d, L = %.2f) ===\n", K, L);

    if (actual_n <= K)
    {
        printf("Недостаточно отсчётов для шага K = %d (имеется %d).\n\n", K, actual_n);
    }
    else
    {
        printf("\nQUE:\n");
        for (i = K; i < actual_n; i++)
        {
            q_que[i] = calc_ratio(que[i], que[i - K]);
            st_que[i] = check_state(q_que[i], L);
            if (st_que[i] == 1)
            {
                printf("  t=%d: Q[%d] = %.4f (|Q - 1| = %.4f) -> ТРЕВОГА\n",
                    i + 1, i, q_que[i], fabs(q_que[i] - 1.0));
            }
            else
            {
                printf("  t=%d: Q[%d] = %.4f (|Q - 1| = %.4f) -> НОРМА\n",
                    i + 1, i, q_que[i], fabs(q_que[i] - 1.0));
            }
        }

        printf("\nTLS:\n");
        for (i = K; i < actual_n; i++)
        {
            q_tls[i] = calc_ratio(tls[i], tls[i - K]);
            st_tls[i] = check_state(q_tls[i], L);
            if (st_tls[i] == 1)
            {
                printf("  t=%d: Q[%d] = %.4f (|Q - 1| = %.4f) -> ТРЕВОГА\n",
                    i + 1, i, q_tls[i], fabs(q_tls[i] - 1.0));
            }
            else
            {
                printf("  t=%d: Q[%d] = %.4f (|Q - 1| = %.4f) -> НОРМА\n",
                    i + 1, i, q_tls[i], fabs(q_tls[i] - 1.0));
            }
        }

        printf("\nDNS:\n");
        for (i = K; i < actual_n; i++)
        {
            q_dns[i] = calc_ratio(dns[i], dns[i - K]);
            st_dns[i] = check_state(q_dns[i], L);
            if (st_dns[i] == 1)
            {
                printf("  t=%d: Q[%d] = %.4f (|Q - 1| = %.4f) -> ТРЕВОГА\n",
                    i + 1, i, q_dns[i], fabs(q_dns[i] - 1.0));
            }
            else
            {
                printf("  t=%d: Q[%d] = %.4f (|Q - 1| = %.4f) -> НОРМА\n",
                    i + 1, i, q_dns[i], fabs(q_dns[i] - 1.0));
            }
        }
        printf("\n");
    }

    /* 3. Анализ динамики: инциденты */
    printf("=== 3. Анализ динамики: инциденты (ровно 1 проблемный компонент) ===\n");
    inc_count = 0;
    for (i = K; i < actual_n; i++)
    {
        if (check_incident(st_que[i], st_tls[i], st_dns[i]) == 1)
        {
            if (st_que[i] == 1)
            {
                bad_type = 0;
                bad_q = (float)q_que[i];
            }
            else if (st_tls[i] == 1)
            {
                bad_type = 1;
                bad_q = (float)q_tls[i];
            }
            else
            {
                bad_type = 2;
                bad_q = (float)q_dns[i];
            }

            incidents[inc_count] = create_incident(i + 1, bad_type, 1, bad_q);
            printf("  t=%d: ИНЦИДЕНТ (компонент: %s, type=%d, count=%d, Q=%.4f)\n",
                incidents[inc_count].time,
                comp_names[incidents[inc_count].type],
                incidents[inc_count].type,
                incidents[inc_count].count,
                incidents[inc_count].value);
            inc_count++;
        }
        else
        {
            printf("  t=%d: инцидента нет\n", i + 1);
        }
    }
    printf("Всего зафиксировано инцидентов: %d\n\n", inc_count);

    /* 4. Поиск локальных пиков */
    printf("=== 4. Поиск локальных пиков (X[i] > X[i-1] и X[i] > X[i+1]) ===\n");
    peak_cnt_que = find_peaks(que, actual_n, peaks_que);
    peak_cnt_tls = find_peaks(tls, actual_n, peaks_tls);
    peak_cnt_dns = find_peaks(dns, actual_n, peaks_dns);

    printf("  QUE (пиков: %d):", peak_cnt_que);
    if (peak_cnt_que == 0)
    {
        printf(" нет\n");
    }
    else
    {
        for (i = 0; i < peak_cnt_que; i++)
        {
            printf(" t=%d (X=%.1f)", peaks_que[i] + 1, que[peaks_que[i]]);
        }
        printf("\n");
    }
    printf("  TLS (пиков: %d):", peak_cnt_tls);
    if (peak_cnt_tls == 0)
    {
        printf(" нет\n");
    }
    else
    {
        for (i = 0; i < peak_cnt_tls; i++)
        {
            printf(" t=%d (X=%.1f)", peaks_tls[i] + 1, tls[peaks_tls[i]]);
        }
        printf("\n");
    }
    printf("  DNS (пиков: %d):", peak_cnt_dns);
    if (peak_cnt_dns == 0)
    {
        printf(" нет\n");
    }
    else
    {
        for (i = 0; i < peak_cnt_dns; i++)
        {
            printf(" t=%d (X=%.1f)", peaks_dns[i] + 1, dns[peaks_dns[i]]);
        }
        printf("\n");
    }
    printf("\n");

    /* 5. Статистический анализ временных рядов X */
    printf("=== 5. Статистический анализ временных рядов X ===\n");
    mean_que = calc_mean(que, actual_n);
    mean_tls = calc_mean(tls, actual_n);
    mean_dns = calc_mean(dns, actual_n);
    cv_que = calc_coefficient_of_variation(que, actual_n);
    cv_tls = calc_coefficient_of_variation(tls, actual_n);
    cv_dns = calc_coefficient_of_variation(dns, actual_n);
    trend_que = compare_interval_parts(que, actual_n);
    trend_tls = compare_interval_parts(tls, actual_n);
    trend_dns = compare_interval_parts(dns, actual_n);
    printf("QUE: среднее = %.4f, min = %.2f, max = %.2f, размах = %.2f, std = %.4f, CV = %.4f (%.2f%%)\n",
        mean_que, calc_min(que, actual_n), calc_max(que, actual_n),
        calc_range(que, actual_n), calc_std_dev(que, actual_n), cv_que, cv_que * 100.0);
    printf("TLS: среднее = %.4f, min = %.2f, max = %.2f, размах = %.2f, std = %.4f, CV = %.4f (%.2f%%)\n",
        mean_tls, calc_min(tls, actual_n), calc_max(tls, actual_n),
        calc_range(tls, actual_n), calc_std_dev(tls, actual_n), cv_tls, cv_tls * 100.0);
    printf("DNS: среднее = %.4f, min = %.2f, max = %.2f, размах = %.2f, std = %.4f, CV = %.4f (%.2f%%)\n\n",
        mean_dns, calc_min(dns, actual_n), calc_max(dns, actual_n),
        calc_range(dns, actual_n), calc_std_dev(dns, actual_n), cv_dns, cv_dns * 100.0);
    /* 6. Сравнение частей интервала */
    printf("=== 6. Сравнение частей интервала (2-я часть минус 1-я часть) ===\n");

    if (trend_que > EPS)
    {
        printf("  QUE: разность средних = %+.4f (рост)\n", trend_que);
    }
    else if (trend_que < -EPS)
    {
        printf("  QUE: разность средних = %+.4f (снижение)\n", trend_que);
    }
    else
    {
        printf("  QUE: разность средних = %+.4f (стабильно)\n", trend_que);
    }
    if (trend_tls > EPS)
    {
        printf("  TLS: разность средних = %+.4f (рост)\n", trend_tls);
    }
    else if (trend_tls < -EPS)
    {
        printf("  TLS: разность средних = %+.4f (снижение)\n", trend_tls);
    }
    else
    {
        printf("  TLS: разность средних = %+.4f (стабильно)\n", trend_tls);
    }
    if (trend_dns > EPS)
    {
        printf("  DNS: разность средних = %+.4f (рост)\n\n", trend_dns);
    }
    else if (trend_dns < -EPS)
    {
        printf("  DNS: разность средних = %+.4f (снижение)\n\n", trend_dns);
    }
    else
    {
        printf("  DNS: разность средних = %+.4f (стабильно)\n\n", trend_dns);
    }
    /* 7. Сравнение компонентов */
    printf("=== 7. Сравнение компонентов ===\n");
    max_mean_idx = compare_components(mean_que, mean_tls, mean_dns);
    max_cv_idx = compare_components(cv_que, cv_tls, cv_dns);
    printf("  Наибольшее среднее значение X: %s\n", comp_names[max_mean_idx]);
    printf("  Наибольшая изменчивость (CV): %s\n", comp_names[max_cv_idx]);

    return 0;
}

/* Проверяет, принадлежит ли код компонента множеству {QUE, TLS, DNS} */
int is_known_component(const char* code)
{
    if (code == NULL)
    {
        return 0;
    }
    if (strcmp(code, "QUE") == 0 ||
        strcmp(code, "TLS") == 0 ||
        strcmp(code, "DNS") == 0)
    {
        return 1;
    }
    return 0;
}

/*
 * Разбирает одну запись формата "значение,время,компонент".
 * Возвращает:
 *   1 - запись корректна и компонент известен (QUE, TLS, DNS);
 *  -1 - формат верный, но код компонента неизвестен (например, XYZ);
 *   0 - некорректный формат или недопустимые значения (X <= 0 или t < 1).
 */
int parse_record(const char* record, double* value, int* time_step, char* code)
{
    double val;
    int t;
    char comp[CODE_LEN];
    if (record == NULL || value == NULL || time_step == NULL || code == NULL)
    {
        return 0;
    }
    if (sscanf(record, " %lf , %d , %15[^,\r\n ]", &val, &t, comp) != 3)
    {
        return 0;
    }
    if (val <= 0.0 || t < 1)
    {
        return 0;
    }
    if (is_known_component(comp) == 0)
    {
        return -1;
    }
    *value = val;
    *time_step = t;
    strcpy(code, comp);
    return 1;
}

/*
 * Читает записи "значение,время,компонент" из файла до конца.
 * Заполняет временные ряды que, tls, dns в порядке времени (индекс t - 1).
 * Возвращает число принятых записей или -1 при ошибке открытия файла.
 */
int read_telemetry_file(const char* filename,
    double que[N], double tls[N], double dns[N],
    int has_que[N], int has_tls[N], int has_dns[N],
    int* skipped_unknown, int* skipped_invalid, int* skipped_overflow)
{
    FILE* f;
    char tok1[CODE_LEN];
    char tok2[CODE_LEN];
    char tok3[CODE_LEN];
    char record[RECORD_LEN];
    double val;
    int t;
    char comp[CODE_LEN];
    int status;
    int accepted;
    int read_count;
    f = fopen(filename, "r");
    if (f == NULL)
    {
        return -1;
    }
    accepted = 0;

    while (1)
    {
        read_count = fscanf(f, " %15[^,\r\n] , %15[^,\r\n] , %15[^,\r\n]", tok1, tok2, tok3);
        if (read_count == EOF)
        {
            break;
        }
        /* Пропускаем возможную запятую после тройки */
        fscanf(f, " ,");
        if (read_count != 3)
        {
            (*skipped_invalid)++;
            break;
        }
        sprintf(record, "%s,%s,%s", tok1, tok2, tok3);
        status = parse_record(record, &val, &t, comp);

        if (status == -1)
        {
            (*skipped_unknown)++;
        }
        else if (status == 0)
        {
            (*skipped_invalid)++;
        }
        else
        {
            if (t > N)
            {
                (*skipped_overflow)++;
            }
            else
            {
                if (strcmp(comp, "QUE") == 0)
                {
                    que[t - 1] = val;
                    has_que[t - 1] = 1;
                }
                else if (strcmp(comp, "TLS") == 0)
                {
                    tls[t - 1] = val;
                    has_tls[t - 1] = 1;
                }
                else if (strcmp(comp, "DNS") == 0)
                {
                    dns[t - 1] = val;
                    has_dns[t - 1] = 1;
                }
                accepted++;
            }
        }
    }
    fclose(f);
    return accepted;
}

/* Вычисляет темп роста Q = current / previous с защитой от деления на 0 */
double calc_ratio(double current, double previous)
{
    if (current <= 0.0 || previous <= 0.0)
    {
        return -1.0;
    }
    return current / previous;
}

/* Проверяет состояние компонента: 1 - ТРЕВОГА (|Q - 1| > threshold), 0 - НОРМА */
int check_state(double q, double threshold)
{
    double diff;

    if (q < 0.0)
    {
        return 1;
    }
    diff = fabs(q - 1.0);
    if (diff > threshold)
    {
        return 1;
    }
    return 0;
}

/* Проверяет логическую формулу: ровно один проблемный компонент из трёх */
int check_incident(int s_que, int s_tls, int s_dns)
{
    if ((s_que == 1 && s_tls == 0 && s_dns == 0) ||
        (s_que == 0 && s_tls == 1 && s_dns == 0) ||
        (s_que == 0 && s_tls == 0 && s_dns == 1))
    {
        return 1;
    }
    return 0;
}

/* Заполняет и возвращает структуру Incident */
Incident create_incident(int time_step, int type, int count, float value)
{
    Incident inc;
    inc.time = time_step;
    inc.type = type;
    inc.count = count;
    inc.value = value;

    return inc;
}

/*
 * Ищет локальные пики: элементы, строго большие обоих соседей (arr[i] > arr[i-1] и arr[i] > arr[i+1]).
 * Граничные элементы (i = 0 и i = n - 1) не проверяются.
 * Записывает индексы пиков в массив peaks и возвращает их количество.
 */
int find_peaks(const double* arr, int n, int* peaks)
{
    int i;
    int count;
    if (arr == NULL || peaks == NULL || n < 3)
    {
        return 0;
    }
    count = 0;
    for (i = 1; i < n - 1; i++)
    {
        if (arr[i] > arr[i - 1] && arr[i] > arr[i + 1])
        {
            peaks[count] = i;
            count++;
        }
    }
    return count;
}

/* Вычисляет среднее арифметическое массива */
double calc_mean(const double* arr, int n)
{
    int i;
    double sum;

    if (arr == NULL || n <= 0)
    {
        return 0.0;
    }
    sum = 0.0;
    for (i = 0; i < n; i++)
    {
        sum += arr[i];
    }
    return sum / n;
}

/* Находит минимальный элемент массива */
double calc_min(const double* arr, int n)
{
    int i;
    double min_val;
    if (arr == NULL || n <= 0)
    {
        return 0.0;
    }

    min_val = arr[0];
    for (i = 1; i < n; i++)
    {
        if (arr[i] < min_val)
        {
            min_val = arr[i];
        }
    }

    return min_val;
}

/* Находит максимальный элемент массива */
double calc_max(const double* arr, int n)
{
    int i;
    double max_val;

    if (arr == NULL || n <= 0)
    {
        return 0.0;
    }

    max_val = arr[0];
    for (i = 1; i < n; i++)
    {
        if (arr[i] > max_val)
        {
            max_val = arr[i];
        }
    }

    return max_val;
}

/* Вычисляет размах (max - min) */
double calc_range(const double* arr, int n)
{
    if (arr == NULL || n <= 0)
    {
        return 0.0;
    }
    return calc_max(arr, n) - calc_min(arr, n);
}

/* Вычисляет среднее квадратическое отклонение (генеральное) */
double calc_std_dev(const double* arr, int n)
{
    int i;
    double mean;
    double diff;
    double sum_sq;

    if (arr == NULL || n <= 0)
    {
        return 0.0;
    }

    mean = calc_mean(arr, n);
    sum_sq = 0.0;
    for (i = 0; i < n; i++)
    {
        diff = arr[i] - mean;
        sum_sq += diff * diff;
    }

    return sqrt(sum_sq / n);
}

/* Вычисляет коэффициент вариации CV = std / mean с защитой от деления на 0 */
double calc_coefficient_of_variation(const double* arr, int n)
{
    double mean;
    double std_dev;

    if (arr == NULL || n <= 0)
    {
        return 0.0;
    }

    mean = calc_mean(arr, n);
    if (fabs(mean) < EPS)
    {
        return 0.0;
    }

    std_dev = calc_std_dev(arr, n);
    return std_dev / mean;
}

/*
 * Сравнивает две части интервала: возвращает (среднее 2-й части - среднее 1-й части).
 * При нечётном n: 1-я часть — первые n/2 элементов, 2-я часть — оставшиеся n - n/2 элементов.
 * При n < 2 (пустая часть) возвращает 0.0.
 */
double compare_interval_parts(const double* arr, int n)
{
    int i;
    int mid;
    double sum1;
    double sum2;
    double mean1;
    double mean2;

    if (arr == NULL || n < 2)
    {
        return 0.0;
    }

    mid = n / 2;
    sum1 = 0.0;
    for (i = 0; i < mid; i++)
    {
        sum1 += arr[i];
    }

    sum2 = 0.0;
    for (i = mid; i < n; i++)
    {
        sum2 += arr[i];
    }

    mean1 = sum1 / mid;
    mean2 = sum2 / (n - mid);

    return mean2 - mean1;
}

/* Сравнивает три компонента по числовой характеристике и возвращает индекс наибольшего (0-QUE, 1-TLS, 2-DNS) */
int compare_components(double v_que, double v_tls, double v_dns)
{
    int best;
    double best_val;

    best = 0;
    best_val = v_que;

    if (v_tls > best_val)
    {
        best_val = v_tls;
        best = 1;
    }
    if (v_dns > best_val)
    {
        best = 2;
    }

    return best;
}
