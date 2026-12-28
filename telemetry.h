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

typedef struct {
    double que[N];
    double tls[N];
    double dns[N];
    int has_que[N];
    int has_tls[N];
    int has_dns[N];
} TelemetryData;

typedef struct {
    int skipped_unknown;
    int skipped_invalid;
    int skipped_overflow;
} ReadStats;

/* Проверяет, принадлежит ли код компонента множеству {QUE, TLS, DNS} */
int is_known_component(char* code);
/* Разбирает и проверяет тройку "значение,время,компонент" (1 - ок, -1 - чужой код, 0 - ошибка) */
int parse_record(char* record, double* value, int* time_step, char* code);
/* Записывает одно измерение в соответствующий временной ряд структуры TelemetryData */
void store_measurement(TelemetryData* data, char* comp, int time_step, double val);
/* Читает телеметрию из файла, фильтрует ошибки и заполняет data и stats */
int read_telemetry_file(char* filename, TelemetryData* data, ReadStats* stats);

/* Вычисляет темп роста Q = current / previous с защитой от неположительных значений */
double calc_ratio(double current, double previous);
/* Определяет состояние компонента по условию |Q - 1| > threshold (1 - ТРЕВОГА, 0 - НОРМА) */
int check_state(double q, double threshold);
/* Проверяет правило инцидента: ровно один проблемный компонент из трёх */
int check_incident(int s_que, int s_tls, int s_dns);
/* Создаёт и возвращает заполненную структуру Incident */
Incident create_incident(int time_step, int type, int count, float value);

/* Находит индексы локальных пиков (элементов, строго больших обоих соседей) */
int find_peaks(double* arr, int n, int* peaks);

/* Вычисляет среднее арифметическое элементов массива */
double calc_mean(double* arr, int n);
/* Находит минимальный элемент массива */
double calc_min(double* arr, int n);
/* Находит максимальный элемент массива */
double calc_max(double* arr, int n);
/* Вычисляет размах выборки (max - min) */
double calc_range(double* arr, int n);
/* Вычисляет генеральное среднее квадратическое отклонение */
double calc_std_dev(double* arr, int n);
/* Вычисляет коэффициент вариации CV = std / mean с защитой от деления на ноль */
double calc_coefficient_of_variation(double* arr, int n);
/* Вычисляет разность средних второй и первой частей интервала */
double compare_interval_parts(double* arr, int n);
/* Сравнивает три компонента и возвращает индекс наибольшего (0 - QUE, 1 - TLS, 2 - DNS) */
int compare_components(double v_que, double v_tls, double v_dns);