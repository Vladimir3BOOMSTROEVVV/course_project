#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <string.h>
#include <locale.h>
#include <math.h>
#include "telemetry.h"
int is_known_component(char* code) {
    if (code == NULL) {
        return 0;
    }
    if (strcmp(code, "QUE") == 0 || strcmp(code, "TLS") == 0 || strcmp(code, "DNS") == 0) {
        return 1;
    }
    return 0;
}
int parse_record(char* record, double* value, int* time_step, char* code) {
    double val;
    int t;
    char comp[CODE_LEN];
    if (record == NULL || value == NULL || time_step == NULL || code == NULL) {
        return 0;
    }
    if (sscanf(record, " %lf , %d , %15[^,\r\n ]", &val, &t, comp) != 3) {
        return 0;
    }
    if (val <= 0.0 || t < 1) {
        return 0;
    }
    if (is_known_component(comp) == 0) {
        return -1;
    }
    *value = val;
    *time_step = t;
    strcpy(code, comp);
    return 1;
}

void store_measurement(TelemetryData* data, char* comp, int time_step, double val) {
    if (data == NULL || comp == NULL || time_step < 1 || time_step > N) {
        return;
    }
    if (strcmp(comp, "QUE") == 0) {
        data->que[time_step - 1] = val;
        data->has_que[time_step - 1] = 1;
    }
    else if (strcmp(comp, "TLS") == 0) {
        data->tls[time_step - 1] = val;
        data->has_tls[time_step - 1] = 1;
    }
    else if (strcmp(comp, "DNS") == 0) {
        data->dns[time_step - 1] = val;
        data->has_dns[time_step - 1] = 1;
    }
}

int read_telemetry_file(char* filename, TelemetryData* data, ReadStats* stats) {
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

    if (filename == NULL || data == NULL || stats == NULL) {
        return -1;
    }

    stats->skipped_unknown = 0;
    stats->skipped_invalid = 0;
    stats->skipped_overflow = 0;

    f = fopen(filename, "r");
    if (f == NULL) {
        return -1;
    }

    accepted = 0;
    while (1) {
        read_count = fscanf(f, " %15[^,\r\n] , %15[^,\r\n] , %15[^,\r\n]", tok1, tok2, tok3);
        if (read_count == EOF) {
            break;
        }
        fscanf(f, " ,");
        if (read_count != 3) {
            stats->skipped_invalid++;
            break;
        }
        sprintf(record, "%s,%s,%s", tok1, tok2, tok3);
        status = parse_record(record, &val, &t, comp);
        if (status == -1) {
            stats->skipped_unknown++;
        }
        else if (status == 0) {
            stats->skipped_invalid++;
        }
        else if (t > N) {
            stats->skipped_overflow++;
        }
        else {
            store_measurement(data, comp, t, val);
            accepted++;
        }
    }
    fclose(f);
    return accepted;
}

double calc_ratio(double current, double previous) {
    if (current <= 0.0 || previous <= 0.0) {
        return -1.0;
    }
    return current / previous;
}

int check_state(double q, double threshold) {
    double diff;
    if (q < 0.0) {
        return 1;
    }
    diff = fabs(q - 1.0);
    if (diff > threshold) {
        return 1;
    }
    return 0;
}

int check_incident(int s_que, int s_tls, int s_dns) {
    if ((s_que == 1 && s_tls == 0 && s_dns == 0) || (s_que == 0 && s_tls == 1 && s_dns == 0) || (s_que == 0 && s_tls == 0 && s_dns == 1)) {
        return 1;
    }
    return 0;
}

Incident create_incident(int time_step, int type, int count, float value) {
    Incident inc;
    inc.time = time_step;
    inc.type = type;
    inc.count = count;
    inc.value = value;
    return inc;
}

int find_peaks(double* arr, int n, int* peaks) {
    int i;
    int count;
    if (arr == NULL || peaks == NULL || n < 3) {
        return 0;
    }
    count = 0;
    for (i = 1; i < n - 1; i++) {
        if (arr[i] > arr[i - 1] && arr[i] > arr[i + 1]) {
            peaks[count] = i;
            count++;
        }
    }
    return count;
}

double calc_mean(double* arr, int n) {
    int i;
    double sum;
    if (arr == NULL || n <= 0) {
        return 0.0;
    }
    sum = 0.0;
    for (i = 0; i < n; i++) {
        sum += arr[i];
    }
    return sum / n;
}

double calc_min(double* arr, int n) {
    int i;
    double min_val;
    if (arr == NULL || n <= 0) {
        return 0.0;
    }
    min_val = arr[0];
    for (i = 1; i < n; i++) {
        if (arr[i] < min_val) {
            min_val = arr[i];
        }
    }
    return min_val;
}

double calc_max(double* arr, int n) {
    int i;
    double max_val;
    if (arr == NULL || n <= 0) {
        return 0.0;
    }
    max_val = arr[0];
    for (i = 1; i < n; i++) {
        if (arr[i] > max_val) {
            max_val = arr[i];
        }
    }
    return max_val;
}

double calc_range(double* arr, int n) {
    if (arr == NULL || n <= 0) {
        return 0.0;
    }
    return calc_max(arr, n) - calc_min(arr, n);
}

double calc_std_dev(double* arr, int n) {
    int i;
    double mean;
    double diff;
    double sum_sq;
    if (arr == NULL || n <= 0) {
        return 0.0;
    }
    mean = calc_mean(arr, n);
    sum_sq = 0.0;
    for (i = 0; i < n; i++) {
        diff = arr[i] - mean;
        sum_sq += diff * diff;
    }
    return sqrt(sum_sq / n);
}

double calc_coefficient_of_variation(double* arr, int n) {
    double mean;
    double std_dev;
    if (arr == NULL || n <= 0) {
        return 0.0;
    }
    mean = calc_mean(arr, n);
    if (fabs(mean) < EPS) {
        return 0.0;
    }
    std_dev = calc_std_dev(arr, n);
    return std_dev / mean;
}

double compare_interval_parts(double* arr, int n) {
    int i;
    int mid;
    double sum1;
    double sum2;
    double mean1;
    double mean2;
    mid = n / 2;
    if (arr == NULL || n < 2) {
        return 0.0;
    }
    sum1 = 0.0;
    for (i = 0; i < mid; i++) {
        sum1 += arr[i];
    }
    sum2 = 0.0;
    for (i = mid; i < n; i++) {
        sum2 += arr[i];
    }
    mean1 = sum1 / mid;
    mean2 = sum2 / (n - mid);
    return mean2 - mean1;
}

int compare_components(double v_que, double v_tls, double v_dns) {
    int best;
    double best_val;
    best = 0;
    best_val = v_que;
    if (v_tls > best_val) {
        best_val = v_tls;
        best = 1;
    }
    if (v_dns > best_val) {
        best = 2;
    }
    return best;
}