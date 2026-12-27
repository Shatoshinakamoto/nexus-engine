// After steps.mts: the large picture while SD-Turbo is still loaded; the runtime has to make room (LTX-E6).
export default async ({p,OUT,log}:any)=>{
 await p.goto("http://127.0.0.1:4180/?left-running",{waitUntil:"networkidle"});
 await p.getByRole("button",{name:/^Studio/}).first().click();
 await p.locator(".recipe-tile",{has:p.locator("strong",{hasText:/^Large picture$/})}).click();
 await p.locator("#studio-recipe-prompt").fill("a lighthouse on a cliff at sunset, waves below");
 await p.waitForTimeout(2500);
 const form=p.locator("section,article,div",{has:p.locator("#studio-recipe-prompt")}).last();
 log.push("before: "+(await p.locator("[role=status]").allInnerTexts()).filter((t:string)=>t.startsWith("Memory")).join(" / "));
 await p.getByRole("button",{name:"Make it",exact:true}).click(); await p.waitForTimeout(800);
 const dlg=p.getByRole("dialog"); if(await dlg.count()){log.push("question: "+(await dlg.innerText()).replace(/\n/g," | ")); await p.screenshot({path:`${OUT}/6-question.png`}); await dlg.getByRole("button").last().click();}
 const t=Date.now(); const region=p.getByRole("region",{name:"Your jobs"});
 await region.locator("img").first().waitFor({timeout:240000}); log.push(`picture after ${Math.round((Date.now()-t)/1000)} s`);
 await region.scrollIntoViewIfNeeded(); await p.waitForTimeout(500);
 log.push("jobs: "+(await region.innerText()).replace(/\n/g," | ")); await p.screenshot({path:`${OUT}/7-large-result.png`});
};
