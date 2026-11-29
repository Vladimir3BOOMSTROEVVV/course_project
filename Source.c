#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <string.h>
#include <locale.h>
#include <math.h>

typedef struct {
    int time;
    int type;
    int count;
    float value;
} Incident;

/* Прототипы функций */
double read_value(void);
double calc_ratio(double current, double previous);
int check_state(double q, double threshold);
int check_incident(int s_que, int s_tls, int s_dns);
Incident create_incident(int time_step, int type, int count, float value);
int is_known_component(const char* code);
int parse_record(const char* record);

int main(void)
{
    /* Массивы исходных значений X для 5 отсчётов */
    double que[5];
    double tls[5];
    double dns[5];

    /* Массивы производных показателей Q */
    double q_que[5];
    double q_tls[5];
    double q_dns[5];

    /* Массивы состояний: 0 - НОРМА, 1 - ТРЕВОГА */
    int st_que[5];
    int st_tls[5];
    int st_dns[5];

    double L;
    int i;
    int bad_type;
    float bad_q;
    Incident inc;

    setlocale(LC_ALL, "RUS");
    setlocale(LC_NUMERIC, "C"); /* чтобы дробные числа вводились через точку */

    L = 0.05;

    printf("Программа контроля облачной инфраструктуры (вариант 8).\n");
    printf("Рассчитывает темп роста показателей компонентов QUE, TLS, DNS,\n");
    printf("определяет состояние компонентов и фиксирует инциденты.\n\n");

    /* 1. Ввод 5 значений для QUE */
    printf("Введите 5 положительных значений для QUE:\n");
    for (i = 0; i < 5; i++)
    {
        printf("  QUE[t=%d] = ", i + 1);
        que[i] = read_value();
        if (que[i] <= 0.0)
        {
            printf("Ошибка: значение X должно быть больше 0.\n");
            return 1;
        }
    }
    printf("\n");

    /* 2. Ввод 5 значений для TLS */
    printf("Введите 5 положительных значений для TLS:\n");
    for (i = 0; i < 5; i++)
    {
        printf("  TLS[t=%d] = ", i + 1);
        tls[i] = read_value();
        if (tls[i] <= 0.0)
        {
            printf("Ошибка: значение X должно быть больше 0.\n");
            return 1;
        }
    }
    printf("\n");

    /* 3. Ввод 5 значений для DNS */
    printf("Введите 5 положительных значений для DNS:\n");
    for (i = 0; i < 5; i++)
    {
        printf("  DNS[t=%d] = ", i + 1);
        dns[i] = read_value();
        if (dns[i] <= 0.0)
        {
            printf("Ошибка: значение X должно быть больше 0.\n");
            return 1;
        }
    }
    printf("\n");

    /* 4. Расчёт Q и проверка состояния для каждого компонента */
    printf("=== Результаты расчёта и контроля (k = 1, L = %.2f) ===\n", L);

    printf("\nQUE:\n");
    for (i = 1; i < 5; i++)
    {
        q_que[i] = calc_ratio(que[i], que[i - 1]);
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
    for (i = 1; i < 5; i++)
    {
        q_tls[i] = calc_ratio(tls[i], tls[i - 1]);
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
    for (i = 1; i < 5; i++)
    {
        q_dns[i] = calc_ratio(dns[i], dns[i - 1]);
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

    /* 5. Проверка правила инцидента по отсчётам (ровно один проблемный) */
    printf("\n=== Анализ инцидентов (правило: ровно 1 проблемный компонент) ===\n");
    for (i = 1; i < 5; i++)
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

            inc = create_incident(i + 1, bad_type, 1, bad_q);
            printf("  t=%d: ИНЦИДЕНТ (type=%d, count=%d, Q=%.4f)\n",
                inc.time, inc.type, inc.count, inc.value);
        }
        else
        {
            printf("  t=%d: инцидента нет\n", i + 1);
        }
    }

    return 0;
}

/* Считывает одно вещественное число с клавиатуры */
double read_value(void)
{
    double x;

    x = -1.0;
    if (scanf("%lf", &x) != 1)
    {
        return -1.0;
    }
    return x;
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

/* Проверяет, что проблемный ровно один компонент из трёх */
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

/* Проверяет, является ли код компонента известным (QUE, TLS или DNS) */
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

/* Заглушка для Этапа 2: разбор одной записи формата "значение,время,компонент" */
int parse_record(const char* record)
{
    if (record == NULL || strlen(record) == 0)
    {
        return 0;
    }
    return 1;
}
