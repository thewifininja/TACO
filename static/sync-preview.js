const plan = document.querySelector("[data-sync-plan]");
const tools = plan.querySelector("[data-plan-tools]");
const search = tools.querySelector("[data-plan-search]");
const policy = tools.querySelector("[data-plan-policy]");
const filters = [...tools.querySelectorAll("[data-plan-filter]")];
const empty = plan.querySelector("[data-plan-empty]");
const count = plan.querySelector("[data-plan-count]");
const rows = [...plan.querySelectorAll("[data-plan-row]")].map((row) => ({
    row,
    searchableText: [...row.querySelectorAll("[data-plan-field]")]
        .map((cell) => cell.innerText.toLocaleLowerCase())
        .join(" "),
}));
let action = "";

function filterPlan() {
    const query = search.value.trim().toLocaleLowerCase();
    const policyId = policy?.value;
    let visible = 0;
    for (const { row, searchableText } of rows) {
        const matches = (!action || row.dataset.planRow === action)
            && (!policyId || row.dataset.planPolicyId === policyId)
            && searchableText.includes(query);
        row.hidden = !matches;
        visible += Number(matches);
    }
    empty.hidden = visible > 0;
    count.textContent = `${visible} of ${rows.length} entries`;
}

search.addEventListener("input", filterPlan);
policy?.addEventListener("change", filterPlan);
for (const button of filters) {
    button.addEventListener("click", () => {
        action = button.dataset.planFilter;
        for (const filter of filters) {
            filter.setAttribute("aria-pressed", String(filter === button));
        }
        filterPlan();
    });
}

filterPlan();
tools.hidden = false;
count.hidden = false;
