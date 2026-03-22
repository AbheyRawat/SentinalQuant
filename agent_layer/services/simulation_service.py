import numpy as np

def run_monte_carlo(breach_probability: float):
    """
    Monte Carlo simulation for cyber risk financial impact.
    """
    n_sims = 10000
    
    breaches = np.random.binomial(1, breach_probability, n_sims)
    potential_losses = np.random.uniform(20000, 1000000, n_sims)
    actual_losses = breaches * potential_losses

    return {
        "annual_loss_expectancy": round(float(np.mean(actual_losses)), 2),
        "min_loss": round(float(np.min(actual_losses)), 2),
        "max_loss": round(float(np.max(actual_losses)), 2),
        "p90_loss": round(float(np.percentile(actual_losses, 90)), 2),
        "std_dev": round(float(np.std(actual_losses)), 2),
        "loss_range": [
            round(float(np.min(actual_losses)), 2),
            round(float(np.max(actual_losses)), 2)
        ]
    }